package com.auth.token;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class TokenHasherTest {

    @Test
    void hash_sameInput_isDeterministicSha256OfPepperThenToken() throws Exception {
        var hasher = new TokenHasher("pepper");

        var expected = MessageDigest.getInstance("SHA-256").digest("peppertoken".getBytes(StandardCharsets.UTF_8));

        assertThat(hasher.hash("token")).hasSize(32).isEqualTo(expected).isEqualTo(hasher.hash("token"));
    }

    @Test
    void hash_differentPepper_producesDifferentHash() {
        assertThat(new TokenHasher("pepper-a").hash("token")).isNotEqualTo(new TokenHasher("pepper-b").hash("token"));
    }

    @Test
    void hash_differentToken_producesDifferentHash() {
        var hasher = new TokenHasher("pepper");

        assertThat(hasher.hash("token-a")).isNotEqualTo(hasher.hash("token-b"));
    }
}
