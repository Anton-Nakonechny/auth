package com.auth.token;

import java.security.SecureRandom;
import java.util.Base64;

import org.springframework.stereotype.Component;

/** 32 bytes from {@link SecureRandom}, unpadded base64url (43 chars). */
@Component
public class TokenGenerator {

    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();

    private final SecureRandom random = new SecureRandom();

    public String generate() {
        var bytes = new byte[32];
        random.nextBytes(bytes);
        return ENCODER.encodeToString(bytes);
    }
}
