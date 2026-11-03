package com.auth.web.dto;

import java.time.Instant;

import com.auth.token.Session;

public record TokenPairResponse(String accessToken, Instant accessExpiresAt, String refreshToken, Instant refreshExpiresAt, UserView user) {

    public static TokenPairResponse of(Session session) {
        var tokens = session.tokens();
        return new TokenPairResponse(tokens.accessToken(), tokens.accessExpiresAt(), tokens.refreshToken(), tokens.refreshExpiresAt(),
                new UserView(session.user().id(), session.user().email()));
    }
}
