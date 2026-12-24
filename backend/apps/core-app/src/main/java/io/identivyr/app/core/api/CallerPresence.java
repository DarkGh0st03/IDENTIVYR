package io.identivyr.app.core.api;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.util.function.BooleanSupplier;
import org.apache.catalina.connector.Request;
import org.apache.catalina.connector.Response;
import org.apache.catalina.valves.ValveBase;
import org.apache.coyote.ActionCode;
import org.springframework.boot.tomcat.servlet.TomcatServletWebServerFactory;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;
import org.springframework.stereotype.Component;

/**
 * Tells a request that waits whether its caller is still connected. A servlet learns it only by reading or writing, and
 * while it waits it does neither; so this asks Tomcat for a read that does not block. At the end of the connection Tomcat
 * reports one available byte, because the next read has to fail. A next request that arrives meanwhile is more than one
 * byte, and stays in the buffer until its time. If only its first byte has arrived, the two cannot be told apart and the
 * caller counts as gone: it is then refused as if its turn had not come.
 *
 * <p>A caller that closes only its own direction after the question counts as gone. Browsers and HTTP clients do not do that.
 */
@Component
final class CallerPresence implements WebServerFactoryCustomizer<TomcatServletWebServerFactory> {

    private static final String ATTRIBUTE = CallerPresence.class.getName();

    @Override
    public void customize(TomcatServletWebServerFactory factory) {
        factory.addContextValves(new PresenceValve());
    }

    /** To be asked by the thread of the request, after the body was read. Without Tomcat the caller counts as present. */
    static BooleanSupplier of(HttpServletRequest request) {
        return request.getAttribute(ATTRIBUTE) instanceof BooleanSupplier present ? present : () -> true;
    }

    private static final class PresenceValve extends ValveBase {

        PresenceValve() {
            super(true); // it does nothing that would stop asynchronous requests
        }

        @Override
        public void invoke(Request request, Response response) throws IOException, ServletException {
            org.apache.coyote.Request connection = request.getCoyoteRequest();
            BooleanSupplier present = () -> !atTheEnd(connection);
            request.setAttribute(ATTRIBUTE, present);
            getNext().invoke(request, response);
        }

        private static boolean atTheEnd(org.apache.coyote.Request connection) {
            connection.action(ActionCode.AVAILABLE, Boolean.TRUE);
            return connection.getAvailable() == 1;
        }
    }
}
