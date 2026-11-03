package com.auth.google;

/** The verified claims auth-service uses from a Google ID token. */
public record GoogleIdentity(String subject, String email, boolean emailVerified) { }
