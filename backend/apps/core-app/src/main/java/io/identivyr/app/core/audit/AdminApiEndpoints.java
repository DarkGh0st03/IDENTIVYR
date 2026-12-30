package io.identivyr.app.core.audit;

import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The paths of the administrative API, for audit records of denied requests.
 *
 * @param paths exact request paths of the mapped endpoints
 */
public record AdminApiEndpoints(Set<String> paths) {

    private static final Pattern VARIABLE = Pattern.compile("\\{[a-z][a-zA-Z]*}");

    public AdminApiEndpoints {
        paths = Set.copyOf(paths);
    }

    /**
     * The endpoint a request path belongs to, as its template ({@code /api/v1/admin/observation-runs/{run}/abandonment}),
     * or {@code unmapped}: only known endpoints are ever recorded, never a path a caller chose.
     */
    public String endpointOf(String path) {
        if (paths.contains(path)) {
            return path;
        }
        for (String template : paths) {
            if (template.contains("{") && matches(template, path)) {
                return template;
            }
        }
        return "unmapped";
    }

    private static boolean matches(String template, String path) {
        StringBuilder regex = new StringBuilder();
        int last = 0;
        Matcher variable = VARIABLE.matcher(template);
        while (variable.find()) {
            regex.append(Pattern.quote(template.substring(last, variable.start()))).append("(?:[A-Za-z0-9-]{1,64}|G(0[1-9]|10)(?::|%3[Aa])[0-9a-f]{64})");
            last = variable.end();
        }
        regex.append(Pattern.quote(template.substring(last)));
        return path.matches(regex.toString());
    }
}
