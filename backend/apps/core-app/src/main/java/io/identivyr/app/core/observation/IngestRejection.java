package io.identivyr.app.core.observation;

/**
 * A delivery the core refuses, with the HTTP status and a stable code for the response. The code
 * names the rule; neither carries delivered content.
 */
public final class IngestRejection extends RuntimeException {

    private static final long serialVersionUID = 1L;

    private final int status;
    private final String code;

    public IngestRejection(int status, String code) {
        super(status + " " + code, null, false, false);
        this.status = status;
        this.code = code;
    }

    public int status() {
        return status;
    }

    public String code() {
        return code;
    }

    static IngestRejection badRequest(String code) {
        return new IngestRejection(400, code);
    }

    static IngestRejection forbidden(String code) {
        return new IngestRejection(403, code);
    }

    static IngestRejection unknownRun() {
        return new IngestRejection(404, "unknown-run");
    }

    static IngestRejection conflict(String code) {
        return new IngestRejection(409, code);
    }

    static IngestRejection unprocessable(String code) {
        return new IngestRejection(422, code);
    }
}
