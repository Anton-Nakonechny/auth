package com.auth.client;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.web.client.RestClient;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AuthClientTest {

    private static final String ID = "11111111-1111-1111-1111-111111111111";

    private FakeAuthService auth;
    private MutableClock clock;
    private AuthClient client;

    @BeforeEach
    void setUp() throws Exception {
        auth = new FakeAuthService();
        clock = new MutableClock(Instant.parse("2026-11-03T10:00:00Z"));
        client = new AuthClient(auth.baseUrl(), Duration.ofSeconds(60), Duration.ofSeconds(2), RestClient.builder(), clock);
    }

    @AfterEach
    void tearDown() {
        auth.close();
    }

    @Test
    void authenticate_validToken_returnsUserAndSendsBearer() {
        auth.reply("GET /api/auth/me", 200, FakeAuthService.meJson(ID, "user@example.com", "[]", "null"));

        var user = client.authenticate("tok");

        assertThat(user).contains(new AuthenticatedUser(UUID.fromString(ID), "user@example.com", Set.of(), Optional.empty()));
        assertThat(user.orElseThrow().isAdmin()).isFalse();
        assertThat(auth.last("GET /api/auth/me").authorization()).isEqualTo("Bearer tok");
    }

    @Test
    void authenticate_adminWithActor_mapsRolesAndActor() {
        auth.reply("GET /api/auth/me", 200, FakeAuthService.meJson(ID, "user@example.com", "[\"ADMIN\"]",
                "{\"id\":\"22222222-2222-2222-2222-222222222222\",\"email\":\"admin@example.com\"}"));

        var user = client.authenticate("tok").orElseThrow();

        assertThat(user.isAdmin()).isTrue();
        assertThat(user.actor()).contains(new Actor(UUID.fromString("22222222-2222-2222-2222-222222222222"), "admin@example.com"));
    }

    @Test
    void authenticate_401_returnsEmpty() {
        auth.reply("GET /api/auth/me", 401, "{\"message\":\"Session expired\"}");

        assertThat(client.authenticate("tok")).isEmpty();
    }

    @Test
    void authenticate_serverError_throwsAuthUnavailable() {
        auth.reply("GET /api/auth/me", 500, "{\"message\":\"boom\"}");

        assertThatThrownBy(() -> client.authenticate("tok")).isInstanceOf(AuthUnavailableException.class);
    }

    @Test
    void authenticate_okWithMalformedBody_throwsAuthUnavailable() {
        auth.reply("GET /api/auth/me", 200, "<html>proxy error page</html>");

        assertThatThrownBy(() -> client.authenticate("tok")).isInstanceOf(AuthUnavailableException.class);
    }

    @Test
    void authenticate_okWithBadExpiresAt_throwsAuthUnavailable() {
        auth.reply("GET /api/auth/me", 200, "{\"id\":\"" + ID + "\",\"email\":\"user@example.com\",\"roles\":[],\"expiresAt\":\"soon\"}");

        assertThatThrownBy(() -> client.authenticate("tok")).isInstanceOf(AuthUnavailableException.class);
    }

    @Test
    void authenticate_unreachable_throwsAuthUnavailable() {
        var down = new AuthClient(URI.create("http://127.0.0.1:1"), Duration.ofSeconds(60), Duration.ofSeconds(2), RestClient.builder(), clock);

        assertThatThrownBy(() -> down.authenticate("tok")).isInstanceOf(AuthUnavailableException.class);
    }

    @Test
    void authenticate_twiceWithinTtl_callsServiceOnce() {
        auth.reply("GET /api/auth/me", 200, FakeAuthService.meJson(ID, "user@example.com", "[]", "null"));

        client.authenticate("tok");
        clock.advance(Duration.ofSeconds(59));
        var second = client.authenticate("tok");

        assertThat(second).isPresent();
        assertThat(auth.count("GET /api/auth/me")).isEqualTo(1);
    }

    @Test
    void authenticate_afterTtl_callsServiceAgain() {
        auth.reply("GET /api/auth/me", 200, FakeAuthService.meJson(ID, "user@example.com", "[]", "null"));

        client.authenticate("tok");
        clock.advance(Duration.ofSeconds(61));
        client.authenticate("tok");

        assertThat(auth.count("GET /api/auth/me")).isEqualTo(2);
    }

    @Test
    void authenticate_rejectedToken_isNotCached() {
        auth.reply("GET /api/auth/me", 401, "{\"message\":\"Session expired\"}");

        client.authenticate("tok");
        client.authenticate("tok");

        assertThat(auth.count("GET /api/auth/me")).isEqualTo(2);
    }

    @Test
    void evict_cachedToken_nextCallHitsService() {
        auth.reply("GET /api/auth/me", 200, FakeAuthService.meJson(ID, "user@example.com", "[]", "null"));
        client.authenticate("tok");
        auth.reply("GET /api/auth/me", 401, "{\"message\":\"Session expired\"}");

        client.evict("tok");

        assertThat(client.authenticate("tok")).isEmpty();
        assertThat(auth.count("GET /api/auth/me")).isEqualTo(2);
    }

    static final class MutableClock extends Clock {

        private Instant now;

        MutableClock(Instant now) {
            this.now = now;
        }

        void advance(Duration duration) {
            now = now.plus(duration);
        }

        @Override
        public ZoneOffset getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }
}
