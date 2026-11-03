package com.auth.client;

import java.time.Clock;
import java.time.Duration;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.client.RestClient;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** The proxy with a tiny {@code auth.client.timeout}, so slow-reply behaviour needs no long waits beyond the poll budget. */
class AuthProxyTest {

    private static final Duration TIMEOUT = Duration.ofMillis(100);

    private FakeAuthService auth;
    private MockMvc mvc;

    @BeforeEach
    void setUp() throws Exception {
        auth = new FakeAuthService();
        var properties = new AuthClientProperties(auth.baseUrl(), Duration.ofSeconds(60), TIMEOUT, new AuthClientProperties.Proxy(true));
        var client = new AuthClient(auth.baseUrl(), Duration.ofSeconds(60), TIMEOUT, RestClient.builder(), Clock.systemUTC());
        mvc = MockMvcBuilders.routerFunctions(new AuthProxy(properties, RestClient.builder(), client).routes()).build();
    }

    @AfterEach
    void tearDown() {
        auth.close();
    }

    @Test
    void devicePoll_authServiceTakesLongerThanTenSeconds_forwardsReply() throws Exception {
        auth.reply("POST /api/auth/device/poll", 200, "{\"accessToken\":\"a\"}");
        auth.delay = Duration.ofMillis(10_500);

        mvc.perform(post("/api/auth/device/poll").contentType(MediaType.APPLICATION_JSON).content("{\"loginId\":\"abc\"}"))
                .andExpect(status().isOk())
                .andExpect(content().string("{\"accessToken\":\"a\"}"));
    }
}
