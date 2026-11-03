package com.auth.token;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * {@code SHA-256(pepper ‖ token)} — the only form of a token the database ever sees. The
 * pepper is a server secret, so a leaked table can't be checked against guessed tokens.
 */
public class TokenHasher {

    private final byte[] pepper;

    public TokenHasher(String pepper) {
        this.pepper = pepper.getBytes(StandardCharsets.UTF_8);
    }

    public byte[] hash(String rawToken) {
        try {
            var digest = MessageDigest.getInstance("SHA-256");
            digest.update(pepper);
            return digest.digest(rawToken.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is always available", e);
        }
    }
}
