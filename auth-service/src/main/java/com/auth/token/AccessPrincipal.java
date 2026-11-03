package com.auth.token;

import java.time.Instant;
import java.util.List;

import com.auth.user.AppUser;

/** The user behind a valid access token. */
public record AccessPrincipal(AppUser user, List<String> roles, Instant expiresAt) { }
