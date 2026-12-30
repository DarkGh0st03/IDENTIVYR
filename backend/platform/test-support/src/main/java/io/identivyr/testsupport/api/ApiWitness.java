package io.identivyr.testsupport.api;

import io.identivyr.testsupport.api.ApiDescription.Exchange;
import io.identivyr.testsupport.api.JsonSchema.Result;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ReadListener;
import jakarta.servlet.RequestDispatcher;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.WriteListener;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletResponseWrapper;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.Charset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentSkipListSet;
import java.util.concurrent.atomic.AtomicInteger;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.ApplicationContextInitializer;
import org.springframework.context.support.GenericApplicationContext;
import org.springframework.core.Ordered;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Compares every answer that an application gives in a test, errors included, with the description of its API (NFR-018). Each application
 * names a subclass in {@code META-INF/spring.factories} of its tests, and {@link ApiWitnessExtension} fails the class in which an answer
 * is not as described. So a new route, status, parameter or field is noticed by the test that shows it, whoever writes it.
 *
 * <p>It is the outermost filter: it copies what passes and changes nothing.
 */
public abstract class ApiWitness implements ApplicationContextInitializer<GenericApplicationContext> {

    /** What was seen since the last class ended. */
    static final Set<String> PROBLEMS = new ConcurrentSkipListSet<>();
    static final Set<String> SEEN = new ConcurrentSkipListSet<>();
    /** The tests of one module are about one application. */
    static volatile ApiDescription described;
    private static final AtomicInteger UNDER_WAY = new AtomicInteger();

    private final ApiDescription description;
    private final List<String> prefixes;

    /** @param prefixes the addresses under them are the API; the others are the probes and the files of the console */
    protected ApiWitness(ApiDescription description, String... prefixes) {
        this.description = description;
        this.prefixes = List.of(prefixes);
        described = description;
    }

    @Override
    public void initialize(GenericApplicationContext context) {
        if (context instanceof WebApplicationContext) {
            // Registered as the application registers its own, and before them: with the same order, the first registered is the outermost.
            // Else a filter that answers an error by itself would answer where nothing is compared.
            context.registerBean("apiWitness", FilterRegistrationBean.class, () -> {
                var registration = new FilterRegistrationBean<>(new Copying(description, prefixes));
                registration.setOrder(Ordered.HIGHEST_PRECEDENCE);
                return registration;
            });
        }
    }

    /** The server ends a request a little after the client has its answer. */
    static void waitForTheLast() throws InterruptedException {
        for (int i = 0; i < 500 && UNDER_WAY.get() > 0; i++) {
            Thread.sleep(10);
        }
    }

    static final class Copying extends OncePerRequestFilter {

        private final ApiDescription description;
        private final List<String> prefixes;

        Copying(ApiDescription description, List<String> prefixes) {
            this.description = description;
            this.prefixes = prefixes;
        }

        /** The answer to an error is written by a second dispatch. */
        @Override
        protected boolean shouldNotFilterErrorDispatch() {
            return false;
        }

        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                throws ServletException, IOException {
            boolean error = request.getDispatcherType() == DispatcherType.ERROR;
            String path = error ? String.valueOf(request.getAttribute(RequestDispatcher.ERROR_REQUEST_URI)) : request.getRequestURI();
            if (prefixes.stream().noneMatch(p -> (path + "/").startsWith(p))) {
                chain.doFilter(request, response);
                return;
            }
            CopiedRequest asked = new CopiedRequest(request);
            CopiedResponse answered = new CopiedResponse(response);
            UNDER_WAY.incrementAndGet();
            try {
                chain.doFilter(asked, answered);
                if (!answered.error) {
                    try {
                        judge(path, asked, answered);
                    } catch (RuntimeException e) { // it would be an error of the application, or an answer that never came
                        PROBLEMS.add(request.getMethod() + " " + path + ", answer " + response.getStatus() + ": it cannot be compared: " + e);
                    }
                }
            } finally {
                UNDER_WAY.decrementAndGet();
            }
        }

        private void judge(String path, CopiedRequest request, CopiedResponse response) throws IOException {
            if (response.writer != null) {
                response.writer.flush();
            }
            Map<String, List<String>> query = new LinkedHashMap<>();
            if (!request.read.isEmpty() || request.getContentLengthLong() <= 0 && request.getHeader("Transfer-Encoding") == null) {
                // Not for a body that the application has left unread: it may never come, and to ask would be to wait for it.
                request.getParameterMap().forEach((name, values) -> query.put(name, List.of(values)));
            }
            Map<String, String> headers = new TreeMap<>();
            for (String name : ApiDescription.HEADERS) {
                if (response.getHeader(name) != null) {
                    headers.put(name, response.getHeader(name));
                }
            }
            // The second dispatch of an error is always a GET: the method of the request is in an attribute.
            String method = request.getDispatcherType() == DispatcherType.ERROR
                    ? String.valueOf(request.getAttribute(RequestDispatcher.ERROR_METHOD)) : request.getMethod();
            boolean services = request.isSecure(); // the other port has no certificate of its own: docs/api-reference.md
            String route = description.operation(services, method, path).map(ApiDescription.Operation::route).orElse(method + " " + path);
            Result result = description.judge(new Exchange(services, method, path, query, Set.copyOf(request.read), request.body.toByteArray(),
                    response.getStatus(), response.getContentType(), headers, response.body.toByteArray()));
            result.problems().forEach(p -> PROBLEMS.add(route + ", answer " + response.getStatus() + ": " + p));
            SEEN.addAll(result.used());
        }
    }

    /** Copies what the application reads of the body, and notes the parameters it asks for. */
    private static final class CopiedRequest extends HttpServletRequestWrapper {

        private final ByteArrayOutputStream body = new ByteArrayOutputStream();
        private final Set<String> read = new TreeSet<>();

        CopiedRequest(HttpServletRequest request) {
            super(request);
        }

        private void read(String name) {
            // Spring asks for name[] too: another way to write the same parameter.
            read.add(name.endsWith("[]") ? name.substring(0, name.length() - 2) : name);
        }

        @Override
        public String getParameter(String name) {
            read(name);
            return super.getParameter(name);
        }

        @Override
        public String[] getParameterValues(String name) {
            read(name);
            return super.getParameterValues(name);
        }

        @Override
        public ServletInputStream getInputStream() throws IOException {
            ServletInputStream in = super.getInputStream();
            return new ServletInputStream() {
                @Override
                public int read() throws IOException {
                    int b = in.read();
                    if (b >= 0) {
                        body.write(b);
                    }
                    return b;
                }

                @Override
                public int read(byte[] bytes, int from, int length) throws IOException {
                    int n = in.read(bytes, from, length);
                    if (n > 0) {
                        body.write(bytes, from, n);
                    }
                    return n;
                }

                @Override
                public boolean isFinished() {
                    return in.isFinished();
                }

                @Override
                public boolean isReady() {
                    return in.isReady();
                }

                @Override
                public void setReadListener(ReadListener listener) {
                    in.setReadListener(listener);
                }
            };
        }
    }

    /** Copies the body of the answer. */
    private static final class CopiedResponse extends HttpServletResponseWrapper {

        private final ByteArrayOutputStream body = new ByteArrayOutputStream();
        private PrintWriter writer;
        private boolean error;

        CopiedResponse(HttpServletResponse response) {
            super(response);
        }

        @Override
        public void sendError(int status) throws IOException {
            error = true;
            super.sendError(status);
        }

        @Override
        public void sendError(int status, String message) throws IOException {
            error = true;
            super.sendError(status, message);
        }

        @Override
        public ServletOutputStream getOutputStream() throws IOException {
            ServletOutputStream out = super.getOutputStream();
            return new ServletOutputStream() {
                @Override
                public void write(int b) throws IOException {
                    out.write(b);
                    body.write(b);
                }

                @Override
                public void write(byte[] bytes, int from, int length) throws IOException {
                    out.write(bytes, from, length);
                    body.write(bytes, from, length);
                }

                @Override
                public void flush() throws IOException {
                    out.flush();
                }

                @Override
                public void close() throws IOException {
                    out.close();
                }

                @Override
                public boolean isReady() {
                    return out.isReady();
                }

                @Override
                public void setWriteListener(WriteListener listener) {
                    out.setWriteListener(listener);
                }
            };
        }

        @Override
        public PrintWriter getWriter() throws IOException {
            if (writer == null) {
                writer = new PrintWriter(new OutputStreamWriter(getOutputStream(), Charset.forName(getCharacterEncoding())));
            }
            return writer;
        }
    }
}
