package com.auth;

import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import com.auth.google.DeviceAuthorization;
import com.auth.google.DeviceResult;
import com.auth.google.GoogleAuthException;
import com.auth.google.GoogleDeviceGateway;
import com.auth.google.GoogleIdentity;
import com.auth.token.ExpiredTokenSweeper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.boot.test.context.SpringBootTest.WebEnvironment.RANDOM_PORT;

/**
 * Black-box E2E suite: the whole service over HTTP against a real Postgres. The only
 * faked boundary is {@link GoogleDeviceGateway}.
 */
@SpringBootTest(webEnvironment = RANDOM_PORT)
@Testcontainers
class AuthApiTest {

    @Container
    @ServiceConnection
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:17");

    @Autowired TestRestTemplate rest;
    @Autowired ObjectMapper mapper;
    @Autowired JdbcTemplate jdbc;
    @Autowired ExpiredTokenSweeper sweeper;
    @MockitoBean GoogleDeviceGateway google;

    @BeforeEach
    void cleanDatabase() {
        jdbc.execute("truncate app_user, user_identity, auth_token, user_role, auth_audit, device_login cascade");
    }

    // ---------------------------------------------------------------- device flow

    @Test
    void deviceStart_returnsUserCodeAndHidesDeviceCode() {
        when(google.start()).thenReturn(authorization("secret-device-code"));

        var resp = start();

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.OK);
        var body = json(resp);
        assertThat(UUID.fromString(body.get("loginId").asText())).isNotNull();
        assertThat(body.get("userCode").asText()).isEqualTo("ABCD-EFGH");
        assertThat(body.get("verificationUrl").asText()).isEqualTo("https://www.google.com/device");
        assertThat(body.get("interval").asInt()).isEqualTo(5);
        assertThat(Instant.parse(body.get("expiresAt").asText())).isAfter(Instant.now().plus(Duration.ofMinutes(29)));
        assertThat(resp.getBody()).doesNotContain("secret-device-code");
    }

    @Test
    void devicePoll_pending_returns202() {
        when(google.start()).thenReturn(authorization("dc"));
        when(google.poll("dc")).thenReturn(new DeviceResult.Pending());
        var loginId = json(start()).get("loginId").asText();

        var resp = poll(loginId);

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.ACCEPTED);
        assertThat(json(resp).get("status").asText()).isEqualTo("pending");
    }

    @Test
    void devicePoll_beforeInterval_doesNotCallGoogle() {
        when(google.start()).thenReturn(authorization("dc"));
        when(google.poll("dc")).thenReturn(new DeviceResult.Pending());
        var loginId = json(start()).get("loginId").asText();

        poll(loginId);
        var second = poll(loginId);

        assertThat(second.getStatusCode()).isEqualTo(HttpStatus.ACCEPTED);
        assertThat(json(second).get("status").asText()).isEqualTo("pending");
        verify(google, times(1)).poll("dc");
    }

    @Test
    void devicePoll_googleFails_waitsIntervalBeforeAskingAgain() {
        when(google.start()).thenReturn(authorization("dc"));
        when(google.poll("dc")).thenThrow(new GoogleAuthException("Google is unreachable"));
        var loginId = json(start()).get("loginId").asText();

        var first = poll(loginId);
        var second = poll(loginId);

        assertThat(first.getStatusCode()).isEqualTo(HttpStatus.BAD_GATEWAY);
        assertThat(second.getStatusCode()).isEqualTo(HttpStatus.ACCEPTED);
        assertThat(json(second).get("status").asText()).isEqualTo("pending");
        verify(google, times(1)).poll("dc");
    }

    @Test
    void devicePoll_slowDown_returns202SlowDownAndWidensInterval() {
        when(google.start()).thenReturn(authorization("dc"));
        when(google.poll("dc")).thenReturn(new DeviceResult.SlowDown());
        var loginId = json(start()).get("loginId").asText();

        var resp = poll(loginId);

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.ACCEPTED);
        assertThat(json(resp).get("status").asText()).isEqualTo("slow_down");
        assertThat(json(resp).get("interval").asInt()).isEqualTo(10);
    }

    @Test
    void devicePoll_success_createsUserIdentityAndTokenPair() {
        var body = login("sub-1", "user@example.com");

        assertThat(body.get("accessToken").asText()).isNotBlank();
        assertThat(body.get("refreshToken").asText()).isNotBlank().isNotEqualTo(body.get("accessToken").asText());
        assertThat(Instant.parse(body.get("accessExpiresAt").asText()))
                .isBetween(Instant.now().plus(Duration.ofMinutes(59)), Instant.now().plus(Duration.ofMinutes(61)));
        assertThat(Instant.parse(body.get("refreshExpiresAt").asText()))
                .isBetween(Instant.now().plus(Duration.ofDays(7)).minusSeconds(60), Instant.now().plus(Duration.ofDays(7)).plusSeconds(60));
        var userId = UUID.fromString(body.get("user").get("id").asText());
        assertThat(body.get("user").get("email").asText()).isEqualTo("user@example.com");

        assertThat(count("select count(*) from app_user where id = ? and email = 'user@example.com'", userId)).isEqualTo(1);
        assertThat(count("select count(*) from user_identity where provider = 'google' and subject = 'sub-1' and user_id = ?", userId)).isEqualTo(1);
        assertThat(jdbc.queryForList("select kind from auth_token where user_id = ? order by kind", String.class, userId))
                .containsExactly("ACCESS", "REFRESH");
        assertThat(count("select count(distinct family_id) from auth_token")).isEqualTo(1);
        assertThat(count("select count(*) from device_login")).isZero();
    }

    @Test
    void devicePoll_existingEmail_linksToSameUser() {
        var first = login("sub-1", "user@example.com");
        var second = login("sub-2", "user@example.com");

        assertThat(second.get("user").get("id").asText()).isEqualTo(first.get("user").get("id").asText());
        assertThat(count("select count(*) from app_user")).isEqualTo(1);
        assertThat(count("select count(*) from user_identity")).isEqualTo(2);
    }

    @Test
    void devicePoll_sameSubjectNewEmail_updatesEmail() {
        var first = login("sub-1", "old@example.com");
        var second = login("sub-1", "new@example.com");

        assertThat(second.get("user").get("id").asText()).isEqualTo(first.get("user").get("id").asText());
        assertThat(json(me(second.get("accessToken").asText())).get("email").asText()).isEqualTo("new@example.com");
        assertThat(count("select count(*) from user_identity where email = 'new@example.com'")).isEqualTo(1);
    }

    @Test
    void devicePoll_unverifiedEmail_returns401() {
        when(google.start()).thenReturn(authorization("dc"));
        when(google.poll("dc")).thenReturn(new DeviceResult.Success(new GoogleIdentity("sub-1", "user@example.com", false)));
        var loginId = json(start()).get("loginId").asText();

        var resp = poll(loginId);

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(json(resp).get("message").asText()).isNotBlank();
        assertThat(count("select count(*) from app_user")).isZero();
        assertThat(count("select count(*) from auth_token")).isZero();
        assertThat(count("select count(*) from device_login")).isZero();
    }

    @Test
    void devicePoll_denied_returns410() {
        when(google.start()).thenReturn(authorization("dc"));
        when(google.poll("dc")).thenReturn(new DeviceResult.Denied());
        var loginId = json(start()).get("loginId").asText();

        var resp = poll(loginId);

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.GONE);
        assertThat(json(resp).get("message").asText()).isNotBlank();
        assertThat(count("select count(*) from device_login")).isZero();
    }

    @Test
    void devicePoll_expiredAtGoogle_returns410() {
        when(google.start()).thenReturn(authorization("dc"));
        when(google.poll("dc")).thenReturn(new DeviceResult.Expired());
        var loginId = json(start()).get("loginId").asText();

        assertThat(poll(loginId).getStatusCode()).isEqualTo(HttpStatus.GONE);
        assertThat(count("select count(*) from device_login")).isZero();
    }

    @Test
    void devicePoll_pastExpiresAt_returns410WithoutCallingGoogle() {
        when(google.start()).thenReturn(authorization("dc"));
        var loginId = json(start()).get("loginId").asText();
        jdbc.update("update device_login set expires_at = now() - interval '1 minute'");

        assertThat(poll(loginId).getStatusCode()).isEqualTo(HttpStatus.GONE);
        verify(google, never()).poll(anyString());
    }

    @Test
    void devicePoll_linkFailsAfterGoogleApproved_returns410AndDropsLogin() {
        login("sub-a", "a@example.com");
        login("sub-b", "b@example.com");
        when(google.start()).thenReturn(authorization("dc"));
        when(google.poll("dc")).thenReturn(new DeviceResult.Success(new GoogleIdentity("sub-b", "a@example.com", true)));
        var loginId = json(start()).get("loginId").asText();

        var first = poll(loginId);
        var second = poll(loginId);

        assertThat(first.getStatusCode()).isEqualTo(HttpStatus.GONE);
        assertThat(json(first).get("message").asText()).isNotBlank();
        assertThat(second.getStatusCode()).isEqualTo(HttpStatus.GONE);
        verify(google, times(1)).poll("dc");
        assertThat(count("select count(*) from device_login")).isZero();
        assertThat(count("select count(*) from auth_token where user_id = (select user_id from user_identity where subject = 'sub-b')"))
                .isEqualTo(2);
    }

    @Test
    void devicePoll_unknownLoginId_returns410() {
        assertThat(poll(UUID.randomUUID().toString()).getStatusCode()).isEqualTo(HttpStatus.GONE);
    }

    @Test
    void devicePoll_missingLoginId_returns400() {
        var resp = rest.postForEntity("/api/auth/device/poll", jsonBody("{}"), String.class);

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(json(resp).get("message").asText()).isNotBlank();
    }

    // ------------------------------------------------------- access + refresh tokens

    @Test
    void me_validAccess_returnsUser() {
        var login = login("sub-1", "user@example.com");

        var resp = me(login.get("accessToken").asText());

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.OK);
        var body = json(resp);
        assertThat(body.get("id").asText()).isEqualTo(login.get("user").get("id").asText());
        assertThat(body.get("email").asText()).isEqualTo("user@example.com");
        assertThat(body.get("expiresAt").asText()).isEqualTo(login.get("accessExpiresAt").asText());
    }

    @Test
    void me_expiredAccess_returns401() {
        var login = login("sub-1", "user@example.com");
        jdbc.update("update auth_token set expires_at = now() - interval '1 second' where kind = 'ACCESS'");

        var resp = me(login.get("accessToken").asText());

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(json(resp).get("message").asText()).isNotBlank();
    }

    @Test
    void me_noBearer_returns401() {
        assertThat(rest.getForEntity("/api/auth/me", String.class).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void me_refreshTokenAsBearer_returns401() {
        var login = login("sub-1", "user@example.com");

        assertThat(me(login.get("refreshToken").asText()).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void refresh_valid_rotatesPair() {
        var login = login("sub-1", "user@example.com");

        var resp = refresh(login.get("refreshToken").asText());

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.OK);
        var pair = json(resp);
        assertThat(pair.get("accessToken").asText()).isNotEqualTo(login.get("accessToken").asText());
        assertThat(pair.get("refreshToken").asText()).isNotEqualTo(login.get("refreshToken").asText());
        assertThat(pair.get("user").get("id").asText()).isEqualTo(login.get("user").get("id").asText());
        assertThat(me(pair.get("accessToken").asText()).getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(count("select count(*) from auth_token where kind = 'REFRESH' and used_at is not null")).isEqualTo(1);
        assertThat(count("select count(distinct family_id) from auth_token")).isEqualTo(1);
    }

    @Test
    void refresh_repeatedWithinGrace_issuesPairAndKeepsFamily() {
        var login = login("sub-1", "user@example.com");
        var first = json(refresh(login.get("refreshToken").asText()));

        var repeat = refresh(login.get("refreshToken").asText());

        assertThat(repeat.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(json(repeat).get("accessToken").asText()).isNotEqualTo(first.get("accessToken").asText());
        assertThat(me(first.get("accessToken").asText()).getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(me(json(repeat).get("accessToken").asText()).getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(count("select count(*) from auth_audit where action = 'REFRESH_REUSE'")).isZero();
    }

    @Test
    void refresh_reusedToken_revokesFamily() {
        var login = login("sub-1", "user@example.com");
        var rotated = json(refresh(login.get("refreshToken").asText()));
        jdbc.update("update auth_token set used_at = used_at - interval '1 minute' where used_at is not null");

        var reuse = refresh(login.get("refreshToken").asText());

        assertThat(reuse.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(me(rotated.get("accessToken").asText()).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(refresh(rotated.get("refreshToken").asText()).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void refresh_expired_returns401() {
        var login = login("sub-1", "user@example.com");
        jdbc.update("update auth_token set expires_at = now() - interval '1 second' where kind = 'REFRESH'");

        assertThat(refresh(login.get("refreshToken").asText()).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void refresh_withAccessToken_returns401() {
        var login = login("sub-1", "user@example.com");

        assertThat(refresh(login.get("accessToken").asText()).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void logout_revokesAccessAndRefresh() {
        var login = login("sub-1", "user@example.com");

        var resp = logout(login.get("accessToken").asText());

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.NO_CONTENT);
        assertThat(me(login.get("accessToken").asText()).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(refresh(login.get("refreshToken").asText()).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(logout(login.get("accessToken").asText()).getStatusCode()).isEqualTo(HttpStatus.NO_CONTENT);
    }

    @Test
    void logout_leavesOtherSessionsAlive() {
        var phone = login("sub-1", "user@example.com");
        var laptop = login("sub-1", "user@example.com");

        logout(phone.get("accessToken").asText());

        assertThat(me(laptop.get("accessToken").asText()).getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    @Test
    void logout_accessExpiredAndSwept_stillRevokesRefresh() {
        var login = login("sub-1", "user@example.com");
        jdbc.update("update auth_token set expires_at = now() - interval '1 second' where kind = 'ACCESS'");
        sweeper.sweep();

        assertThat(logout(login.get("accessToken").asText()).getStatusCode()).isEqualTo(HttpStatus.NO_CONTENT);

        assertThat(refresh(login.get("refreshToken").asText()).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    // ------------------------------------------------------------------- storage

    @Test
    void database_storesOnlyHashes() {
        var login = login("sub-1", "user@example.com");
        var raws = List.of(login.get("accessToken").asText(), login.get("refreshToken").asText());

        var hashes = jdbc.queryForList("select token_hash from auth_token", byte[].class);

        assertThat(hashes).hasSize(2).allSatisfy(hash -> {
            assertThat(hash).hasSize(32);
            for (var raw : raws) {
                assertThat(hash).isNotEqualTo(Base64.getUrlDecoder().decode(raw));
                assertThat(new String(hash)).doesNotContain(raw);
            }
        });
        assertThat(hashes.get(0)).isNotEqualTo(hashes.get(1));
    }

    @Test
    void sweep_deletesExpiredRevokedAndStaleDeviceLogins() {
        var loggedOut = login("sub-1", "out@example.com");
        logout(loggedOut.get("accessToken").asText());
        var active = login("sub-2", "active@example.com");
        var rotated = json(refresh(active.get("refreshToken").asText()));
        jdbc.update("update auth_token set expires_at = now() - interval '1 second' where kind = 'ACCESS' and revoked_at is null");
        when(google.start()).thenReturn(authorization("stale"));
        start();
        jdbc.update("update device_login set expires_at = now() - interval '1 second'");

        sweeper.sweep();

        assertThat(jdbc.queryForList("select kind from auth_token order by kind, used_at nulls last", String.class))
                .containsExactly("ACCESS", "REFRESH", "REFRESH");
        assertThat(count("select count(*) from device_login")).isZero();
        assertThat(logout(rotated.get("accessToken").asText()).getStatusCode()).isEqualTo(HttpStatus.NO_CONTENT);
        assertThat(refresh(rotated.get("refreshToken").asText()).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    // --------------------------------------------------------------------- roles

    @Test
    void devicePoll_bootstrapAdminEmail_grantsAdminRole() {
        var login = login("sub-admin", "Admin@Example.com");

        var body = json(me(login.get("accessToken").asText()));

        assertThat(body.get("roles")).hasSize(1);
        assertThat(body.get("roles").get(0).asText()).isEqualTo("ADMIN");
    }

    @Test
    void me_regularUser_returnsNoRolesAndNoActor() {
        var login = login("sub-1", "user@example.com");

        var body = json(me(login.get("accessToken").asText()));

        assertThat(body.get("roles").isArray()).isTrue();
        assertThat(body.get("roles")).isEmpty();
        assertThat(body.has("actor")).isTrue();
        assertThat(body.get("actor").isNull()).isTrue();
    }

    // ------------------------------------------------------------------- helpers

    private static DeviceAuthorization authorization(String deviceCode) {
        return new DeviceAuthorization(deviceCode, "ABCD-EFGH", "https://www.google.com/device",
                Duration.ofMinutes(30), Duration.ofSeconds(5));
    }

    /** Runs a full device login for a verified Google identity and returns the 200 token-pair body. */
    private JsonNode login(String subject, String email) {
        var deviceCode = "dc-" + UUID.randomUUID();
        when(google.start()).thenReturn(authorization(deviceCode));
        when(google.poll(deviceCode)).thenReturn(new DeviceResult.Success(new GoogleIdentity(subject, email, true)));
        var resp = poll(json(start()).get("loginId").asText());
        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.OK);
        return json(resp);
    }

    private ResponseEntity<String> start() {
        return rest.postForEntity("/api/auth/device/start", null, String.class);
    }

    private ResponseEntity<String> poll(String loginId) {
        return rest.postForEntity("/api/auth/device/poll", jsonBody("{\"loginId\":\"" + loginId + "\"}"), String.class);
    }

    private ResponseEntity<String> refresh(String refreshToken) {
        return rest.postForEntity("/api/auth/refresh", jsonBody("{\"refreshToken\":\"" + refreshToken + "\"}"), String.class);
    }

    private ResponseEntity<String> me(String accessToken) {
        return rest.exchange("/api/auth/me", HttpMethod.GET, new HttpEntity<>(bearer(accessToken)), String.class);
    }

    private ResponseEntity<String> logout(String accessToken) {
        return rest.exchange("/api/auth/logout", HttpMethod.POST, new HttpEntity<>(bearer(accessToken)), String.class);
    }

    private static HttpHeaders bearer(String token) {
        var headers = new HttpHeaders();
        headers.setBearerAuth(token);
        return headers;
    }

    private static HttpEntity<String> jsonBody(String body) {
        var headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        return new HttpEntity<>(body, headers);
    }

    private long count(String sql, Object... args) {
        return jdbc.queryForObject(sql, Long.class, args);
    }

    private JsonNode json(ResponseEntity<String> resp) {
        try {
            return mapper.readTree(resp.getBody());
        } catch (Exception e) {
            throw new AssertionError("Not JSON: " + resp.getBody(), e);
        }
    }
}
