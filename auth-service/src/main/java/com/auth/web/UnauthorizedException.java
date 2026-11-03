package com.auth.web;

public class UnauthorizedException extends RuntimeException {

    public UnauthorizedException() {
        super("Session expired");
    }
}
