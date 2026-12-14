package io.identivyr.evidence;

/** Result of the recorded action. */
public enum Outcome {
    /** The action was authorized and completed. */
    SUCCESS,
    /** The action was refused by an authorization decision. */
    DENIED,
    /** The action was authorized but did not complete. */
    FAILURE
}
