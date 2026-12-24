package io.identivyr.governance;

/**
 * A declaration document that cannot be used. The document is refused as a whole: a part of a desired state is
 * another desired state. {@code code} is stable, {@code path} says where; neither repeats a value of the document.
 */
public final class InvalidDeclarationsException extends IllegalArgumentException {

    private static final long serialVersionUID = 1L;

    private final String code;
    private final String path;

    public InvalidDeclarationsException(String code, String path) {
        super(code + " at " + path);
        this.code = code;
        this.path = path;
    }

    public String code() {
        return code;
    }

    public String path() {
        return path;
    }
}
