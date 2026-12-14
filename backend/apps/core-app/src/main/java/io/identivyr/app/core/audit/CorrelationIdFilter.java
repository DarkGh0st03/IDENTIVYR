package io.identivyr.app.core.audit;

import io.identivyr.evidence.LedgerEventDraft;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.UUID;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Gives every admin API request a correlation id, recorded with its audit events.
 *
 * <p>A client-supplied {@value #HEADER} is kept only if it matches
 * {@link LedgerEventDraft#CORRELATION_ID} (at most 64 characters, no spaces or control
 * characters); otherwise a random UUID is used, so client input never reaches logs or the ledger
 * unchecked. The id is returned in the response header of the same name.
 *
 * <p>Registered in the admin API security filter chain only, not as a global servlet filter.
 */
public final class CorrelationIdFilter extends OncePerRequestFilter {

    public static final String HEADER = "X-Correlation-Id";
    static final String ATTRIBUTE = CorrelationIdFilter.class.getName();

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String supplied = request.getHeader(HEADER);
        String id = supplied != null && LedgerEventDraft.CORRELATION_ID.matcher(supplied).matches()
                ? supplied
                : UUID.randomUUID().toString();
        request.setAttribute(ATTRIBUTE, id);
        response.setHeader(HEADER, id);
        chain.doFilter(request, response);
    }

    /** The request's correlation id; a new one if the filter did not run. */
    public static String of(HttpServletRequest request) {
        return request.getAttribute(ATTRIBUTE) instanceof String id ? id : UUID.randomUUID().toString();
    }
}
