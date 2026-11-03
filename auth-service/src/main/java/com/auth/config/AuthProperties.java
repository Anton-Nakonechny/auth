package com.auth.config;

import java.net.URI;
import java.time.Duration;
import java.util.List;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

/** {@code auth.*}. The Google client id/secret and the pepper come from the gitignored {@code .env.key}. */
@Validated
@ConfigurationProperties("auth")
public record AuthProperties(
        @NotNull @Valid Google google,
        @NotNull @Valid Token token,
        @DefaultValue @Valid Device device,
        @DefaultValue List<String> bootstrapAdminEmails) {

    public record Google(
            @NotBlank String clientId,
            @NotBlank String clientSecret,
            @DefaultValue("https://oauth2.googleapis.com/device/code") URI deviceCodeUrl,
            @DefaultValue("https://oauth2.googleapis.com/token") URI tokenUrl,
            @DefaultValue("10s") Duration timeout) { }

    public record Token(
            @DefaultValue("1h") Duration accessTtl,
            @DefaultValue("7d") Duration refreshTtl,
            @NotBlank @Size(min = 32) String pepper,
            @DefaultValue("10s") Duration refreshReuseGrace) { }

    public record Device(@DefaultValue("openid email") String scope) { }
}
