package com.auth.client;

import java.util.UUID;

/** The admin acting on behalf of {@link AuthenticatedUser#id()} — only set by the future impersonation feature. */
public record Actor(UUID id, String email) { }
