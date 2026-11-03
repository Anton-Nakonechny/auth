package com.auth.client;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Optional;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * No Bearer token: the request passes through anonymously, so open pages keep
 * working. A valid Bearer token: the {@link AuthenticatedUser} is stored as a request
 * attribute. An invalid one: 401 {@code {"message":"Session expired"}}. auth-service down: 503.
 *
 * <p>{@code /api/auth/*} is skipped — the proxy forwards it and auth-service judges the token
 * itself, so logging out with an already-expired token still works.
 */
public class BearerAuthFilter extends OncePerRequestFilter {

    private static final String BEARER = "Bearer ";
    private static final String AUTH_PATHS = "/api/auth/";

    private final AuthClient authClient;

    public BearerAuthFilter(AuthClient authClient) {
        this.authClient = authClient;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return request.getRequestURI().substring(request.getContextPath().length()).startsWith(AUTH_PATHS);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        var token = Optional.ofNullable(request.getHeader(HttpHeaders.AUTHORIZATION))
                .filter(header -> header.startsWith(BEARER))
                .map(header -> header.substring(BEARER.length()).trim());
        if (token.isEmpty()) {
            chain.doFilter(request, response);
            return;
        }
        try {
            var user = authClient.authenticate(token.get());
            if (user.isEmpty()) {
                reject(response, HttpServletResponse.SC_UNAUTHORIZED, "Session expired");
                return;
            }
            request.setAttribute(AuthenticatedUser.REQUEST_ATTRIBUTE, user.get());
        } catch (AuthUnavailableException e) {
            logger.warn("auth-service unavailable", e);
            reject(response, HttpServletResponse.SC_SERVICE_UNAVAILABLE, "Sign-in service unavailable, try again");
            return;
        }
        chain.doFilter(request, response);
    }

    private static void reject(HttpServletResponse response, int status, String message) throws IOException {
        response.setStatus(status);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.getWriter().write("{\"message\":\"" + message + "\"}");
    }
}
