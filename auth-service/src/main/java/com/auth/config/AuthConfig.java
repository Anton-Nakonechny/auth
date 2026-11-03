package com.auth.config;

import java.time.Clock;
import java.util.List;

import com.google.api.client.googleapis.auth.oauth2.GoogleIdTokenVerifier;
import com.google.api.client.http.javanet.NetHttpTransport;
import com.google.api.client.json.gson.GsonFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import com.auth.token.TokenHasher;

@Configuration
class AuthConfig {

    @Bean
    Clock clock() {
        return Clock.systemUTC();
    }

    @Bean
    TokenHasher tokenHasher(AuthProperties properties) {
        return new TokenHasher(properties.token().pepper());
    }

    /** Verifies Google ID tokens against Google's public certs; the audience must be our client id. */
    @Bean
    GoogleIdTokenVerifier googleIdTokenVerifier(AuthProperties properties) {
        return new GoogleIdTokenVerifier.Builder(new NetHttpTransport(), GsonFactory.getDefaultInstance())
                .setAudience(List.of(properties.google().clientId()))
                .build();
    }
}
