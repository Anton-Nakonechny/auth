package com.auth.client;

import java.net.URI;
import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/** {@code auth.client.*}. Nothing is registered unless {@code base-url} is set. */
@ConfigurationProperties("auth.client")
public record AuthClientProperties(
        URI baseUrl,
        @DefaultValue("60s") Duration cacheTtl,
        @DefaultValue("5s") Duration timeout,
        @DefaultValue Proxy proxy) {

    /** {@code proxy.enabled=true} exposes auth-service's /api/auth/* on the consumer's own origin. */
    public record Proxy(@DefaultValue("false") boolean enabled) { }
}
