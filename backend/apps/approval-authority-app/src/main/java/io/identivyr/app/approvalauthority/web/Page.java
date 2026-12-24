package io.identivyr.app.approvalauthority.web;

/**
 * Builds the authority's HTML. Text reaches a page only through {@link #text}, which escapes it: names and descriptions
 * that come from the core, a cluster or a person never become markup. Markup is only what this package writes in
 * {@link #html}.
 */
final class Page {

    private final StringBuilder out = new StringBuilder(4096);

    /** Constant markup of this package, never a value. */
    Page html(String markup) {
        out.append(markup);
        return this;
    }

    /** Any value, as text or as the content of a double-quoted attribute. */
    Page text(Object value) {
        String s = String.valueOf(value);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '&' -> out.append("&amp;");
                case '<' -> out.append("&lt;");
                case '>' -> out.append("&gt;");
                case '"' -> out.append("&quot;");
                case '\'' -> out.append("&#39;");
                default -> out.append(c);
            }
        }
        return this;
    }

    Page row(String label, Object value) {
        return html("<tr><th scope=\"row\">").html(label).html("</th><td>").text(value).html("</td></tr>");
    }

    static Page start(String title) {
        return new Page().html("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" "
                + "content=\"width=device-width, initial-scale=1\"><title>").html(title)
                .html(" - IDENTIVYR approvals</title><link rel=\"stylesheet\" href=\"/approval/style.css\"></head><body><header>"
                        + "<a href=\"/approval\">IDENTIVYR approvals</a></header><main><h1>").html(title).html("</h1>");
    }

    /**
     * A page that goes on by itself to {@code target}. The browser then treats the next request as made by this site and
     * sends the {@code SameSite=Strict} session cookie, which it does not after a redirect from the identity provider.
     * Leaving with a page also keeps {@code form-action 'self'} valid at sign-out.
     */
    static String goOn(String title, String target) {
        return new Page().html("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>").html(title)
                .html("</title><meta http-equiv=\"refresh\" content=\"0;url=").text(target)
                .html("\"></head><body><p><a href=\"").text(target).html("\">Continue</a></p></body></html>").toString();
    }

    String end() {
        return html("</main></body></html>").toString();
    }

    @Override
    public String toString() {
        return out.toString();
    }
}
