package com.auth.google;

/** Google was unreachable, answered with an unexpected error, or sent an ID token that failed verification. */
public class GoogleAuthException extends RuntimeException {

    public GoogleAuthException(String message) {
        super(message);
    }

    public GoogleAuthException(String message, Throwable cause) {
        super(message, cause);
    }
}
