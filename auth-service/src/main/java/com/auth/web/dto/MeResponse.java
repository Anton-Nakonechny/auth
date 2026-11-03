package com.auth.web.dto;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import com.auth.token.AccessPrincipal;

/** {@code actor} is the impersonating admin — always null until the impersonation phase. */
public record MeResponse(UUID id, String email, List<String> roles, UserView actor, Instant expiresAt) {

    public static MeResponse of(AccessPrincipal principal) {
        return new MeResponse(principal.user().id(), principal.user().email(), principal.roles(), null, principal.expiresAt());
    }
}
