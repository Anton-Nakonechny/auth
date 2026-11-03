package com.auth.web;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import com.auth.google.GoogleAuthException;
import com.auth.user.UnverifiedEmailException;
import com.auth.web.dto.ErrorResponse;

/** Errors as {@code {"message": ...}}. */
@RestControllerAdvice
public class ApiExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(ApiExceptionHandler.class);

    @ExceptionHandler({UnauthorizedException.class, UnverifiedEmailException.class})
    @ResponseStatus(HttpStatus.UNAUTHORIZED)
    public ErrorResponse unauthorized(RuntimeException e) {
        return new ErrorResponse(e.getMessage());
    }

    @ExceptionHandler({MethodArgumentNotValidException.class, HttpMessageNotReadableException.class})
    @ResponseStatus(HttpStatus.BAD_REQUEST)
    public ErrorResponse badRequest(Exception e) {
        return new ErrorResponse("Invalid request");
    }

    @ExceptionHandler(GoogleAuthException.class)
    @ResponseStatus(HttpStatus.BAD_GATEWAY)
    public ErrorResponse google(GoogleAuthException e) {
        log.warn("Google sign-in failed", e);
        return new ErrorResponse("Google sign-in is unavailable, try again");
    }
}
