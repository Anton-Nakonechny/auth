package com.auth.client;

import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;

/**
 * The caller behind a valid Bearer token. {@code id} is always the <em>effective</em> user —
 * whose data is read or written. {@code actor} is present only for impersonation sessions
 * (not issued in 0.1.0); the shape is fixed so adding it later breaks no consumer.
 */
public record AuthenticatedUser(UUID id, String email, Set<String> roles, Optional<Actor> actor) {

    /** Request attribute {@link BearerAuthFilter} stores the user under. */
    public static final String REQUEST_ATTRIBUTE = AuthenticatedUser.class.getName();

    public static final String ADMIN = "ADMIN";

    public AuthenticatedUser {
        roles = Set.copyOf(roles);
    }

    public boolean isAdmin() {
        return roles.contains(ADMIN);
    }

    /** The user the filter resolved for this request, empty when it carried no Bearer token or the filter skipped it ({@code /api/auth/*}). */
    public static Optional<AuthenticatedUser> from(HttpServletRequest request) {
        return Optional.ofNullable((AuthenticatedUser) request.getAttribute(REQUEST_ATTRIBUTE));
    }

    /**
     * The user of the request bound to the current thread (Spring's {@link RequestContextHolder}), for code
     * without the request at hand. Empty when anonymous, or off a request thread ({@code @Async}, executors).
     */
    public static Optional<AuthenticatedUser> current() {
        return Optional.ofNullable(RequestContextHolder.getRequestAttributes())
                .map(attrs -> (AuthenticatedUser) attrs.getAttribute(REQUEST_ATTRIBUTE, RequestAttributes.SCOPE_REQUEST));
    }
}
