package com.auth.client;

import java.io.IOException;
import java.net.http.HttpClient;
import java.time.Duration;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.servlet.function.RouterFunction;
import org.springframework.web.servlet.function.RouterFunctions;
import org.springframework.web.servlet.function.ServerRequest;
import org.springframework.web.servlet.function.ServerResponse;

/**
 * Same-origin {@code /api/auth/*} for the browser (no CORS anywhere): forwards to auth-service
 * and returns status and body unchanged. Deliberately not a {@code @Controller}: a consumer
 * whose component scan covers {@code com.auth} must not pick it up, so its routes exist only
 * when the auto-configuration registers them ({@code auth.client.proxy.enabled=true}).
 */
public class AuthProxy {

    private static final String BEARER = "Bearer ";
    /**
     * Room for auth-service's slowest call, a device poll: Google's token call and the ID-token check,
     * each bounded by {@code auth.google.timeout} (10 s). Giving up sooner would drop tokens it issued.
     */
    private static final Duration UPSTREAM_BUDGET = Duration.ofSeconds(30);

    private final RestClient http;
    private final AuthClient authClient;

    public AuthProxy(AuthClientProperties properties, RestClient.Builder restClientBuilder, AuthClient authClient) {
        var factory = new JdkClientHttpRequestFactory(HttpClient.newBuilder().connectTimeout(properties.timeout()).build());
        factory.setReadTimeout(properties.timeout().plus(UPSTREAM_BUDGET));
        this.http = restClientBuilder.clone().baseUrl(properties.baseUrl().toString()).requestFactory(factory).build();
        this.authClient = authClient;
    }

    public RouterFunction<ServerResponse> routes() {
        return RouterFunctions.route()
                .POST("/api/auth/device/start", this::forward)
                .POST("/api/auth/device/poll", this::forward)
                .POST("/api/auth/refresh", this::forward)
                .GET("/api/auth/me", this::forward)
                .POST("/api/auth/logout", this::logout)
                .build();
    }

    private ServerResponse logout(ServerRequest request) throws IOException {
        var authorization = request.headers().firstHeader(HttpHeaders.AUTHORIZATION);
        if (authorization != null && authorization.startsWith(BEARER))
            authClient.evict(authorization.substring(BEARER.length()).trim());
        return forward(request);
    }

    private ServerResponse forward(ServerRequest request) throws IOException {
        var spec = http.method(request.method()).uri(request.path());
        var authorization = request.headers().firstHeader(HttpHeaders.AUTHORIZATION);
        if (authorization != null) spec.header(HttpHeaders.AUTHORIZATION, authorization);
        var body = request.method() == HttpMethod.GET ? new byte[0] : request.servletRequest().getInputStream().readAllBytes();
        if (body.length > 0) {
            spec.contentType(request.headers().contentType().orElse(MediaType.APPLICATION_JSON));
            spec.body(body);
        }
        try {
            return spec.exchange((req, res) -> {
                var bytes = res.getBody().readAllBytes();
                var reply = ServerResponse.status(res.getStatusCode());
                var contentType = res.getHeaders().getContentType();
                if (contentType != null) reply.contentType(contentType);
                return bytes.length == 0 ? reply.build() : reply.body(bytes);
            });
        } catch (RestClientException e) {
            return ServerResponse.status(HttpStatus.SERVICE_UNAVAILABLE)
                    .contentType(MediaType.APPLICATION_JSON)
                    .body("{\"message\":\"Sign-in service unavailable, try again\"}".getBytes());
        }
    }
}
