package com.auth.user;

public class UnverifiedEmailException extends RuntimeException {

    public UnverifiedEmailException() {
        super("Google account email is not verified");
    }
}
