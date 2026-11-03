package com.auth.client;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

import com.sun.net.httpserver.HttpServer;

/** In-process stand-in for auth-service: canned replies per {@code METHOD path}, requests recorded. */
final class FakeAuthService implements AutoCloseable {

    record Reply(int status, String body) { }

    record Recorded(String method, String path, String authorization, String contentType, String body) { }

    private final HttpServer server;
    private final Map<String, Reply> replies = new ConcurrentHashMap<>();
    final List<Recorded> requests = new CopyOnWriteArrayList<>();
    volatile Duration delay = Duration.ZERO;

    FakeAuthService() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            var method = exchange.getRequestMethod();
            var path = exchange.getRequestURI().getPath();
            var body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            var headers = exchange.getRequestHeaders();
            requests.add(new Recorded(method, path, headers.getFirst("Authorization"), headers.getFirst("Content-Type"), body));
            sleep(delay);
            var reply = replies.getOrDefault(method + " " + path, new Reply(404, "{\"message\":\"Not found\"}"));
            var bytes = reply.body().getBytes(StandardCharsets.UTF_8);
            if (bytes.length > 0) exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(reply.status(), bytes.length == 0 ? -1 : bytes.length);
            try (var out = exchange.getResponseBody()) {
                out.write(bytes);
            }
        });
        server.start();
    }

    void reply(String methodAndPath, int status, String body) {
        replies.put(methodAndPath, new Reply(status, body));
    }

    long count(String methodAndPath) {
        return requests.stream().filter(r -> (r.method() + " " + r.path()).equals(methodAndPath)).count();
    }

    Recorded last(String methodAndPath) {
        return requests.stream().filter(r -> (r.method() + " " + r.path()).equals(methodAndPath)).reduce((a, b) -> b).orElseThrow();
    }

    URI baseUrl() {
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort());
    }

    private static void sleep(Duration duration) {
        try {
            Thread.sleep(duration);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    static String meJson(String id, String email, String roles, String actor) {
        return "{\"id\":\"" + id + "\",\"email\":\"" + email + "\",\"roles\":" + roles
                + ",\"actor\":" + actor + ",\"expiresAt\":\"2999-01-01T00:00:00Z\"}";
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
