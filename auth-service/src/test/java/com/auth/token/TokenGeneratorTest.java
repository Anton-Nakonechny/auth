package com.auth.token;

import java.util.Base64;
import java.util.HashSet;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class TokenGeneratorTest {

    private final TokenGenerator generator = new TokenGenerator();

    @Test
    void generate_always_returns32BytesAsUnpaddedBase64Url() {
        var token = generator.generate();

        assertThat(token).hasSize(43).matches("[A-Za-z0-9_-]+");
        assertThat(Base64.getUrlDecoder().decode(token)).hasSize(32);
    }

    @Test
    void generate_repeatedCalls_neverRepeat() {
        var seen = new HashSet<String>();
        for (var i = 0; i < 1000; i++)
            assertThat(seen.add(generator.generate())).isTrue();
    }
}
