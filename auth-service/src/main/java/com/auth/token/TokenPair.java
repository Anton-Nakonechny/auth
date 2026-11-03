package com.auth.token;

import java.time.Instant;

/** Raw tokens, handed to the client exactly once; only their hashes are stored. */
public record TokenPair(String accessToken, Instant accessExpiresAt, String refreshToken, Instant refreshExpiresAt) { }
