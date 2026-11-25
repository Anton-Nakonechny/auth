package com.auth.client;

import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import static org.assertj.core.api.Assertions.assertThat;

class AuthenticatedUserTest {

    @AfterEach
    void unbindRequest() {
        RequestContextHolder.resetRequestAttributes();
    }

    @Test
    void current_requestCarriesUser_returnsUser() {
        var user = new AuthenticatedUser(UUID.randomUUID(), "a@example.com", Set.of(), Optional.empty());
        var request = new MockHttpServletRequest();
        request.setAttribute(AuthenticatedUser.REQUEST_ATTRIBUTE, user);
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));

        assertThat(AuthenticatedUser.current()).contains(user);
    }

    @Test
    void current_anonymousRequest_returnsEmpty() {
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(new MockHttpServletRequest()));

        assertThat(AuthenticatedUser.current()).isEmpty();
    }

    @Test
    void current_requestCompleted_returnsEmpty() {
        var user = new AuthenticatedUser(UUID.randomUUID(), "a@example.com", Set.of(), Optional.empty());
        var request = new MockHttpServletRequest();
        request.setAttribute(AuthenticatedUser.REQUEST_ATTRIBUTE, user);
        var attributes = new ServletRequestAttributes(request);
        RequestContextHolder.setRequestAttributes(attributes);
        attributes.requestCompleted();

        assertThat(AuthenticatedUser.current()).isEmpty();
    }

    @Test
    void current_noRequestBound_returnsEmpty() {
        assertThat(AuthenticatedUser.current()).isEmpty();
    }
}
