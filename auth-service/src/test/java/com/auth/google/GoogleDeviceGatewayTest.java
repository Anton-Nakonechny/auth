package com.auth.google;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Duration;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import com.google.api.client.googleapis.auth.oauth2.GoogleIdToken;
import com.google.api.client.googleapis.auth.oauth2.GoogleIdTokenVerifier;
import com.google.api.client.http.javanet.NetHttpTransport;
import com.google.api.client.json.gson.GsonFactory;
import com.google.api.client.json.webtoken.JsonWebSignature;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.web.client.RestClient;

import com.auth.config.AuthProperties;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

/**
 * Boundary test: an in-process HttpServer stands in for Google's device-code, token and
 * public-cert endpoints. ID tokens are signed with a committed test RSA key whose
 * self-signed cert is served at /certs, so the real GoogleIdTokenVerifier runs.
 */
class GoogleDeviceGatewayTest {

    private static final String CLIENT_ID = "test-client";
    private static final String ISSUER = "https://accounts.google.com";

    private HttpServer server;
    private GoogleDeviceGateway gateway;
    private final Map<String, Map<String, String>> lastForm = new HashMap<>();
    private volatile int tokenStatus;
    private volatile String tokenBody;
    private volatile int deviceStatus;
    private volatile String deviceBody;
    private volatile Duration tokenDelay = Duration.ZERO;
    private volatile Duration certsDelay = Duration.ZERO;

    @BeforeEach
    void startServer() throws IOException {
        var cert = Files.readString(resource("google-test-cert.pem"));
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/device/code", exchange -> respond(exchange, "/device/code", deviceStatus, deviceBody));
        server.createContext("/token", exchange -> {
            sleep(tokenDelay);
            respond(exchange, "/token", tokenStatus, tokenBody);
        });
        server.createContext("/certs", exchange -> {
            sleep(certsDelay);
            respond(exchange, "/certs", 200, "{\"test-kid\":\"" + cert.replace("\n", "\\n") + "\"}");
        });
        server.start();

        var base = "http://127.0.0.1:" + server.getAddress().getPort();
        var properties = new AuthProperties(
                new AuthProperties.Google(CLIENT_ID, "test-secret", URI.create(base + "/device/code"), URI.create(base + "/token"),
                        Duration.ofMillis(500)),
                new AuthProperties.Token(Duration.ofHours(1), Duration.ofDays(7), "p".repeat(32), Duration.ofSeconds(10)),
                new AuthProperties.Device("openid email"),
                List.of());
        var verifier = new GoogleIdTokenVerifier.Builder(new NetHttpTransport(), GsonFactory.getDefaultInstance())
                .setPublicCertsEncodedUrl(base + "/certs")
                .setAudience(List.of(CLIENT_ID))
                .build();
        gateway = new GoogleDeviceGateway(properties, RestClient.builder(), verifier);
    }

    @AfterEach
    void stopServer() {
        server.stop(0);
    }

    @Test
    void start_validResponse_postsClientIdAndScopeAndReturnsAuthorization() {
        deviceStatus = 200;
        deviceBody = """
                {"device_code":"dc-1","user_code":"ABCD-EFGH","verification_url":"https://www.google.com/device",
                 "expires_in":1800,"interval":5}""";

        var authorization = gateway.start();

        assertThat(authorization).isEqualTo(new DeviceAuthorization(
                "dc-1", "ABCD-EFGH", "https://www.google.com/device", Duration.ofMinutes(30), Duration.ofSeconds(5)));
        assertThat(lastForm.get("/device/code")).containsEntry("client_id", CLIENT_ID).containsEntry("scope", "openid email");
    }

    @Test
    void start_googleError_throwsGoogleAuthException() {
        deviceStatus = 401;
        deviceBody = "{\"error\":\"invalid_client\"}";

        assertThatThrownBy(() -> gateway.start()).isInstanceOf(GoogleAuthException.class).hasMessageContaining("invalid_client");
    }

    @Test
    void poll_authorizationPending_returnsPendingAndSendsDeviceGrant() {
        tokenStatus = 428;
        tokenBody = "{\"error\":\"authorization_pending\"}";

        assertThat(gateway.poll("dc-1")).isEqualTo(new DeviceResult.Pending());
        assertThat(lastForm.get("/token"))
                .containsEntry("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
                .containsEntry("device_code", "dc-1")
                .containsEntry("client_id", CLIENT_ID)
                .containsEntry("client_secret", "test-secret");
    }

    @Test
    void poll_slowDown_returnsSlowDown() {
        tokenStatus = 403;
        tokenBody = "{\"error\":\"slow_down\"}";

        assertThat(gateway.poll("dc-1")).isEqualTo(new DeviceResult.SlowDown());
    }

    @Test
    void poll_accessDenied_returnsDenied() {
        tokenStatus = 403;
        tokenBody = "{\"error\":\"access_denied\"}";

        assertThat(gateway.poll("dc-1")).isEqualTo(new DeviceResult.Denied());
    }

    @Test
    void poll_expiredToken_returnsExpired() {
        tokenStatus = 400;
        tokenBody = "{\"error\":\"expired_token\"}";

        assertThat(gateway.poll("dc-1")).isEqualTo(new DeviceResult.Expired());
    }

    @Test
    void poll_invalidGrant_returnsExpired() {
        tokenStatus = 400;
        tokenBody = "{\"error\":\"invalid_grant\"}";

        assertThat(gateway.poll("dc-1")).isEqualTo(new DeviceResult.Expired());
    }

    @Test
    void poll_unknownError_throwsGoogleAuthException() {
        tokenStatus = 401;
        tokenBody = "{\"error\":\"invalid_client\"}";

        assertThatThrownBy(() -> gateway.poll("dc-1")).isInstanceOf(GoogleAuthException.class);
    }

    @Test
    void poll_validIdToken_returnsSuccessWithIdentity() throws Exception {
        tokenStatus = 200;
        tokenBody = tokenResponse(idToken(testKey(), CLIENT_ID, true));

        var result = gateway.poll("dc-1");

        assertThat(result).isEqualTo(new DeviceResult.Success(new GoogleIdentity("sub-1", "user@example.com", true)));
    }

    @Test
    void poll_unverifiedEmail_returnsSuccessWithEmailVerifiedFalse() throws Exception {
        tokenStatus = 200;
        tokenBody = tokenResponse(idToken(testKey(), CLIENT_ID, false));

        assertThat(gateway.poll("dc-1")).isEqualTo(new DeviceResult.Success(new GoogleIdentity("sub-1", "user@example.com", false)));
    }

    @Test
    void poll_idTokenForOtherAudience_throwsGoogleAuthException() throws Exception {
        tokenStatus = 200;
        tokenBody = tokenResponse(idToken(testKey(), "someone-else", true));

        assertThatThrownBy(() -> gateway.poll("dc-1")).isInstanceOf(GoogleAuthException.class);
    }

    @Test
    void poll_idTokenSignedByUnknownKey_throwsGoogleAuthException() throws Exception {
        var foreignKey = KeyPairGenerator.getInstance("RSA").generateKeyPair().getPrivate();
        tokenStatus = 200;
        tokenBody = tokenResponse(idToken(foreignKey, CLIENT_ID, true));

        assertThatThrownBy(() -> gateway.poll("dc-1")).isInstanceOf(GoogleAuthException.class);
    }

    @Test
    void poll_googleHangs_throwsGoogleAuthExceptionAfterTimeout() {
        tokenDelay = Duration.ofSeconds(2);
        tokenStatus = 428;
        tokenBody = "{\"error\":\"authorization_pending\"}";

        assertTimeoutPreemptively(Duration.ofMillis(1500),
                () -> assertThatThrownBy(() -> gateway.poll("dc-1")).isInstanceOf(GoogleAuthException.class));
    }

    @Test
    void poll_certsHang_throwsGoogleAuthExceptionAfterTimeout() throws Exception {
        certsDelay = Duration.ofSeconds(2);
        tokenStatus = 200;
        tokenBody = tokenResponse(idToken(testKey(), CLIENT_ID, true));

        assertTimeoutPreemptively(Duration.ofMillis(1500),
                () -> assertThatThrownBy(() -> gateway.poll("dc-1")).isInstanceOf(GoogleAuthException.class));
    }

    // ------------------------------------------------------------------- helpers

    private static void sleep(Duration duration) {
        try {
            Thread.sleep(duration);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void respond(HttpExchange exchange, String path, int status, String body) throws IOException {
        lastForm.put(path, parseForm(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)));
        var bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        try (var out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }

    private static Map<String, String> parseForm(String form) {
        var map = new HashMap<String, String>();
        if (form.isBlank()) return map;
        for (var pair : form.split("&")) {
            var kv = pair.split("=", 2);
            map.put(URLDecoder.decode(kv[0], StandardCharsets.UTF_8), URLDecoder.decode(kv[1], StandardCharsets.UTF_8));
        }
        return map;
    }

    private static String tokenResponse(String idToken) {
        return "{\"access_token\":\"ya29.x\",\"expires_in\":3599,\"token_type\":\"Bearer\",\"id_token\":\"" + idToken + "\"}";
    }

    private static String idToken(PrivateKey key, String audience, boolean emailVerified) throws Exception {
        var header = new JsonWebSignature.Header().setAlgorithm("RS256").setKeyId("test-kid");
        var now = System.currentTimeMillis() / 1000;
        var payload = new GoogleIdToken.Payload()
                .setIssuer(ISSUER)
                .setAudience(audience)
                .setSubject("sub-1")
                .setEmail("user@example.com")
                .setEmailVerified(emailVerified)
                .setIssuedAtTimeSeconds(now)
                .setExpirationTimeSeconds(now + 3600);
        return JsonWebSignature.signUsingRsaSha256(key, GsonFactory.getDefaultInstance(), header, payload);
    }

    private static PrivateKey testKey() throws Exception {
        var pem = Files.readString(resource("google-test-key.pem"))
                .replaceAll("-----[A-Z ]+-----", "")
                .replaceAll("\\s", "");
        return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(pem)));
    }

    private static Path resource(String name) {
        try {
            return Path.of(GoogleDeviceGatewayTest.class.getClassLoader().getResource(name).toURI());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
