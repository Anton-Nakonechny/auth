package com.auth.google;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.MissingNode;
import com.google.api.client.googleapis.auth.oauth2.GoogleIdToken;
import com.google.api.client.googleapis.auth.oauth2.GoogleIdTokenVerifier;
import org.springframework.http.MediaType;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

import com.auth.config.AuthProperties;

/**
 * The only class that talks to Google: the OAuth device flow for "TVs and Limited Input
 * devices" clients, plus the public certs the ID-token verifier fetches. No other Google API
 * is called; the ID token is all we need.
 */
@Component
public class GoogleDeviceGateway {

    private static final String DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";
    private static final Executor VERIFIER_THREADS = task -> Thread.ofVirtual().name("google-id-token-verifier").start(task);

    private final AuthProperties.Google google;
    private final String scope;
    private final RestClient http;
    private final GoogleIdTokenVerifier verifier;
    private final ObjectMapper mapper = new ObjectMapper();

    public GoogleDeviceGateway(AuthProperties properties, RestClient.Builder restClientBuilder, GoogleIdTokenVerifier verifier) {
        this.google = properties.google();
        this.scope = properties.device().scope();
        var factory = new JdkClientHttpRequestFactory(HttpClient.newBuilder().connectTimeout(google.timeout()).build());
        factory.setReadTimeout(google.timeout());
        this.http = restClientBuilder.clone().requestFactory(factory).build();
        this.verifier = verifier;
    }

    public DeviceAuthorization start() {
        var form = new LinkedMultiValueMap<String, String>();
        form.add("client_id", google.clientId());
        form.add("scope", scope);
        var reply = post(google.deviceCodeUrl(), form);
        if (reply.status() != 200)
            throw new GoogleAuthException("Google device-code request failed: " + reply.status() + " " + reply.error());
        var body = reply.body();
        var verificationUrl = body.hasNonNull("verification_url") ? body.get("verification_url") : body.path("verification_uri");
        return new DeviceAuthorization(
                body.path("device_code").asText(),
                body.path("user_code").asText(),
                verificationUrl.asText(),
                Duration.ofSeconds(body.path("expires_in").asLong()),
                Duration.ofSeconds(body.path("interval").asLong(5)));
    }

    public DeviceResult poll(String deviceCode) {
        var form = new LinkedMultiValueMap<String, String>();
        form.add("client_id", google.clientId());
        form.add("client_secret", google.clientSecret());
        form.add("device_code", deviceCode);
        form.add("grant_type", DEVICE_GRANT);
        var reply = post(google.tokenUrl(), form);
        if (reply.status() == 200) return new DeviceResult.Success(verify(reply.body().path("id_token").asText()));
        return switch (reply.error()) {
            case "authorization_pending" -> new DeviceResult.Pending();
            case "slow_down" -> new DeviceResult.SlowDown();
            case "access_denied" -> new DeviceResult.Denied();
            // invalid_grant: the code was already redeemed, e.g. an approval whose ID token failed verification
            case "expired_token", "invalid_grant" -> new DeviceResult.Expired();
            default -> throw new GoogleAuthException("Google token request failed: " + reply.status() + " " + reply.error());
        };
    }

    /**
     * Bounded by {@code auth.google.timeout}: a cache miss makes the verifier fetch Google's certs
     * over its own transport (20 s timeouts), and {@code poll} runs under a row lock.
     */
    private GoogleIdentity verify(String idToken) {
        GoogleIdToken token;
        var verification = CompletableFuture.supplyAsync(() -> {
            try {
                return verifier.verify(idToken);
            } catch (GeneralSecurityException | IOException e) {
                throw new CompletionException(e);
            }
        }, VERIFIER_THREADS);
        try {
            token = verification.get(google.timeout().toMillis(), TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new GoogleAuthException("Interrupted while verifying the Google ID token", e);
        } catch (ExecutionException | TimeoutException e) {
            throw new GoogleAuthException("Google ID token could not be verified", e);
        }
        if (token == null) throw new GoogleAuthException("Google ID token failed verification");
        var payload = token.getPayload();
        return new GoogleIdentity(payload.getSubject(), payload.getEmail(), Boolean.TRUE.equals(payload.getEmailVerified()));
    }

    private Reply post(URI url, MultiValueMap<String, String> form) {
        try {
            return http.post().uri(url)
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .body(form)
                    .exchange((request, response) -> new Reply(response.getStatusCode().value(), json(response.getBody().readAllBytes())));
        } catch (RestClientException | CancellationException e) {
            // the JDK client surfaces a read timeout as a bare CancellationException on some Spring versions
            throw new GoogleAuthException("Google is unreachable", e);
        }
    }

    private JsonNode json(byte[] bytes) {
        try {
            return mapper.readTree(bytes);
        } catch (IOException e) {
            return MissingNode.getInstance();
        }
    }

    private record Reply(int status, JsonNode body) {

        String error() {
            return body.path("error").asText("");
        }
    }
}
