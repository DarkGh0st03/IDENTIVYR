package io.identivyr.app.core.api;

/** A request parameter is invalid; answered with {@code 400} and no body. */
public class InvalidRequestException extends RuntimeException {

    public InvalidRequestException(String message) {
        super(message);
    }
}
