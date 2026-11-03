package com.auth.client;

/** auth-service could not answer. Becomes a 503 — an outage is never treated as a logout. */
public class AuthUnavailableException extends RuntimeException {

    public AuthUnavailableException(String message) {
        super(message);
    }

    public AuthUnavailableException(String message, Throwable cause) {
        super(message, cause);
    }
}
