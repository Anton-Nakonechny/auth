package com.auth.client;

import java.io.IOException;
import java.net.http.HttpClient;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HashSet;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.http.HttpHeaders;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

/**
 * Validates a Bearer token by asking auth-service ({@code GET /api/auth/me}). Accepted tokens
 * are cached by SHA-256 for {@code cache-ttl} (capped at the token's own expiry); rejected
 * ones are not, so junk tokens from any caller can't fill the cache.
 */
public class AuthClient {

    private static final int PRUNE_THRESHOLD = 10_000;

    private final RestClient http;
    private final Duration cacheTtl;
    private final Clock clock;
    private final ObjectMapper mapper = new ObjectMapper();
    private final Map<String, CachedUser> cache = new ConcurrentHashMap<>();

    public AuthClient(URI baseUrl, Duration cacheTtl, Duration timeout, RestClient.Builder restClientBuilder, Clock clock) {
        var factory = new JdkClientHttpRequestFactory(HttpClient.newBuilder().connectTimeout(timeout).build());
        factory.setReadTimeout(timeout);
        this.http = restClientBuilder.clone().baseUrl(baseUrl.toString()).requestFactory(factory).build();
        this.cacheTtl = cacheTtl;
        this.clock = clock;
    }

    /** Empty when auth-service rejects the token (401). */
    public Optional<AuthenticatedUser> authenticate(String token) {
        var key = key(token);
        var now = clock.instant();
        var cached = cache.get(key);
        if (cached != null && now.isBefore(cached.until())) return Optional.of(cached.user());

        var reply = fetchMe(token);
        if (reply.status() == 401) {
            cache.remove(key);
            return Optional.empty();
        }
        if (reply.status() != 200) throw new AuthUnavailableException("auth-service answered " + reply.status());
        var fresh = parse(reply.body(), now);
        if (cache.size() > PRUNE_THRESHOLD) cache.values().removeIf(entry -> entry.until().compareTo(now) <= 0);
        cache.put(key, fresh);
        return Optional.of(fresh.user());
    }

    /** Forget a token at once (logout), instead of waiting for the cache entry to expire. */
    public void evict(String token) {
        cache.remove(key(token));
    }

    private Reply fetchMe(String token) {
        try {
            return http.get().uri("/api/auth/me")
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                    .exchange((request, response) -> new Reply(response.getStatusCode().value(), json(response.getBody().readAllBytes())));
        } catch (RestClientException e) {
            throw new AuthUnavailableException("auth-service is unreachable", e);
        }
    }

    /** A 200 that isn't a valid {@code /me} body is an outage (503), never a crash (500). */
    private CachedUser parse(JsonNode body, Instant now) {
        try {
            return new CachedUser(toUser(body), earliest(now.plus(cacheTtl), body.path("expiresAt").asText(null)));
        } catch (RuntimeException e) {
            throw new AuthUnavailableException("auth-service answered 200 with an unreadable body", e);
        }
    }

    private static AuthenticatedUser toUser(JsonNode body) {
        var roles = new HashSet<String>();
        body.path("roles").forEach(role -> roles.add(role.asText()));
        var actorNode = body.path("actor");
        var actor = actorNode.isObject()
                ? Optional.of(new Actor(UUID.fromString(actorNode.path("id").asText()), actorNode.path("email").asText()))
                : Optional.<Actor>empty();
        return new AuthenticatedUser(UUID.fromString(body.path("id").asText()), body.path("email").asText(), roles, actor);
    }

    private static Instant earliest(Instant ttlEnd, String tokenExpiresAt) {
        if (tokenExpiresAt == null) return ttlEnd;
        var expiresAt = Instant.parse(tokenExpiresAt);
        return expiresAt.isBefore(ttlEnd) ? expiresAt : ttlEnd;
    }

    private JsonNode json(byte[] bytes) {
        try {
            return mapper.readTree(bytes);
        } catch (IOException e) {
            return mapper.missingNode();
        }
    }

    private static String key(String token) {
        try {
            var digest = MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is always available", e);
        }
    }

    private record Reply(int status, JsonNode body) { }

    private record CachedUser(AuthenticatedUser user, Instant until) { }
}
