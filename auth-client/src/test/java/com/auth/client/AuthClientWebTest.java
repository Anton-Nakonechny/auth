package com.auth.client;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import com.auth.client.consumer.ConsumerApp;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.boot.test.context.SpringBootTest.WebEnvironment.RANDOM_PORT;

/**
 * A consumer app on the auto-configuration (filter + argument resolver + proxy) talking to a
 * fake auth-service — the way consumer apps use the library.
 */
@SpringBootTest(classes = ConsumerApp.class, webEnvironment = RANDOM_PORT)
class AuthClientWebTest {

    private static final String ID = "11111111-1111-1111-1111-111111111111";
    private static final FakeAuthService AUTH = start();

    @Autowired TestRestTemplate rest;

    @DynamicPropertySource
    static void authProperties(DynamicPropertyRegistry registry) {
        registry.add("auth.client.base-url", () -> AUTH.baseUrl().toString());
        registry.add("auth.client.proxy.enabled", () -> "true");
    }

    @BeforeEach
    void reset() {
        AUTH.requests.clear();
    }

    @AfterAll
    static void stop() {
        AUTH.close();
    }

    // -------------------------------------------------------------------- filter

    @Test
    void request_noAuthorizationHeader_passesThroughAnonymously() {
        var resp = rest.getForEntity("/whoami", String.class);

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(resp.getBody()).isEqualTo("anonymous");
        assertThat(AUTH.requests).isEmpty();
    }

    @Test
    void request_validBearer_resolvesCurrentUser() {
        AUTH.reply("GET /api/auth/me", 200, FakeAuthService.meJson(ID, "user@example.com", "[]", "null"));

        var resp = get("/whoami", "valid-token");

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(resp.getBody()).isEqualTo(ID + " user@example.com");
    }

    @Test
    void current_validBearer_returnsUserInsideRequest() {
        AUTH.reply("GET /api/auth/me", 200, FakeAuthService.meJson(ID, "user@example.com", "[]", "null"));

        var resp = get("/whoami-current", "valid-token-current");

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(resp.getBody()).isEqualTo(ID + " user@example.com");
    }

    @Test
    void current_noAuthorizationHeader_returnsEmptyInsideRequest() {
        var resp = rest.getForEntity("/whoami-current", String.class);

        assertThat(resp.getBody()).isEqualTo("anonymous");
    }

    @Test
    void request_invalidBearer_returns401SessionExpired() {
        AUTH.reply("GET /api/auth/me", 401, "{\"message\":\"Session expired\"}");

        var resp = get("/whoami", "bad-token");

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(resp.getHeaders().getContentType().isCompatibleWith(MediaType.APPLICATION_JSON)).isTrue();
        assertThat(resp.getBody()).isEqualTo("{\"message\":\"Session expired\"}");
    }

    @Test
    void request_authServiceError_returns503() {
        AUTH.reply("GET /api/auth/me", 500, "{\"message\":\"boom\"}");

        var resp = get("/whoami", "any-token");

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
        assertThat(resp.getBody()).contains("\"message\"");
    }

    // --------------------------------------------------------------------- proxy

    @Test
    void proxyDeviceStart_forwardsStatusAndBodyUnchanged() {
        AUTH.reply("POST /api/auth/device/start", 200, "{\"loginId\":\"abc\",\"userCode\":\"ABCD-EFGH\"}");

        var resp = rest.postForEntity("/api/auth/device/start", null, String.class);

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(resp.getBody()).isEqualTo("{\"loginId\":\"abc\",\"userCode\":\"ABCD-EFGH\"}");
    }

    @Test
    void proxyDevicePoll_forwardsRequestBodyAndNon2xxStatus() {
        AUTH.reply("POST /api/auth/device/poll", 202, "{\"status\":\"pending\",\"interval\":5}");

        var resp = rest.postForEntity("/api/auth/device/poll", json("{\"loginId\":\"abc\"}"), String.class);

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.ACCEPTED);
        assertThat(resp.getBody()).isEqualTo("{\"status\":\"pending\",\"interval\":5}");
        var forwarded = AUTH.last("POST /api/auth/device/poll");
        assertThat(forwarded.body()).isEqualTo("{\"loginId\":\"abc\"}");
        assertThat(forwarded.contentType()).startsWith("application/json");
    }

    @Test
    void proxyRefresh_forwards401Unchanged() {
        AUTH.reply("POST /api/auth/refresh", 401, "{\"message\":\"Session expired\"}");

        var resp = rest.postForEntity("/api/auth/refresh", json("{\"refreshToken\":\"r\"}"), String.class);

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(resp.getBody()).isEqualTo("{\"message\":\"Session expired\"}");
    }

    @Test
    void proxyMe_forwardsAuthorizationHeader() {
        AUTH.reply("GET /api/auth/me", 200, FakeAuthService.meJson(ID, "user@example.com", "[]", "null"));

        var resp = get("/api/auth/me", "tok-me");

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(AUTH.last("GET /api/auth/me").authorization()).isEqualTo("Bearer tok-me");
        assertThat(AUTH.count("GET /api/auth/me")).isEqualTo(1);
    }

    @Test
    void proxyLogout_invalidBearer_isForwardedNotBlockedByFilter() {
        AUTH.reply("GET /api/auth/me", 401, "{\"message\":\"Session expired\"}");
        AUTH.reply("POST /api/auth/logout", 204, "");

        var resp = post("/api/auth/logout", "stale-token");

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.NO_CONTENT);
        assertThat(AUTH.last("POST /api/auth/logout").authorization()).isEqualTo("Bearer stale-token");
    }

    @Test
    void proxyLogout_evictsCachedToken() {
        AUTH.reply("GET /api/auth/me", 200, FakeAuthService.meJson(ID, "user@example.com", "[]", "null"));
        assertThat(get("/whoami", "tok-logout").getStatusCode()).isEqualTo(HttpStatus.OK);
        AUTH.reply("POST /api/auth/logout", 204, "");
        AUTH.reply("GET /api/auth/me", 401, "{\"message\":\"Session expired\"}");

        post("/api/auth/logout", "tok-logout");

        assertThat(get("/whoami", "tok-logout").getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    // ------------------------------------------------------------------- helpers

    private ResponseEntity<String> get(String path, String token) {
        return rest.exchange(path, HttpMethod.GET, new HttpEntity<>(bearer(token)), String.class);
    }

    private ResponseEntity<String> post(String path, String token) {
        return rest.exchange(path, HttpMethod.POST, new HttpEntity<>(bearer(token)), String.class);
    }

    private static HttpHeaders bearer(String token) {
        var headers = new HttpHeaders();
        headers.setBearerAuth(token);
        return headers;
    }

    private static HttpEntity<String> json(String body) {
        var headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        return new HttpEntity<>(body, headers);
    }

    private static FakeAuthService start() {
        try {
            return new FakeAuthService();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
