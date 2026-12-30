package io.identivyr.platform.security.requests;

import jakarta.servlet.ServletException;
import java.io.IOException;
import java.util.concurrent.atomic.AtomicBoolean;
import org.apache.catalina.connector.Request;
import org.apache.catalina.connector.Response;
import org.apache.catalina.valves.ValveBase;
import org.apache.coyote.ActionCode;

/**
 * Ends a request whose body nobody read. Tomcat would wait for the rest in order to throw it away, and a body that never
 * comes would keep a thread each. What has arrived is read, so that a normal client gets its answer and not a broken
 * connection; for the rest it waits only a moment, and then the connection closes. Not on the ports of the services, whose
 * clients have a certificate, and which have few connections. It goes around the whole engine: the page of errors comes first.
 */
final class UnreadBody extends ValveBase {

    private static final long MOMENT_NANOS = 50_000_000;
    private static final int MOST = 1 << 20;

    UnreadBody() {
        super(true);
    }

    @Override
    public void invoke(Request request, Response response) throws IOException, ServletException {
        try {
            getNext().invoke(request, response);
        } finally {
            if (!request.isSecure() && !request.isAsync() && !read(request.getCoyoteRequest())) {
                response.finishResponse(); // with its last piece: after this the connection may close
                discard(request);
                request.getCoyoteRequest().action(ActionCode.DISABLE_SWALLOW_INPUT, null);
            }
        }
    }

    private static boolean read(org.apache.coyote.Request request) {
        AtomicBoolean read = new AtomicBoolean();
        request.action(ActionCode.REQUEST_BODY_FULLY_READ, read);
        return read.get();
    }

    private static void discard(Request request) {
        if (request.getContentLengthLong() <= 0) {
            return; // in pieces: to know how long the next one is, one has to wait for it
        }
        org.apache.coyote.Request connection = request.getCoyoteRequest();
        long until = System.nanoTime() + MOMENT_NANOS;
        long left = Math.min(request.getContentLengthLong(), MOST);
        try {
            while (left > 0 && System.nanoTime() < until) {
                connection.action(ActionCode.AVAILABLE, Boolean.TRUE);
                int arrived = connection.getAvailable();
                if (arrived > 0) {
                    left -= Math.max(1, request.getInputStream().readNBytes((int) Math.min(arrived, left)).length);
                } else {
                    Thread.sleep(2);
                }
            }
        } catch (IOException | IllegalStateException e) {
            // Gone, or read in another way: nothing to wait for.
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
