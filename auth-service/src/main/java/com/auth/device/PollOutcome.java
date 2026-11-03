package com.auth.device;

import com.auth.token.Session;

public sealed interface PollOutcome {

    /** Still waiting for the user; {@code status} is {@code pending} or {@code slow_down}. */
    record Waiting(String status, long interval) implements PollOutcome { }

    /** Denied, expired, or unknown login — the browser must start over. */
    record Gone(String message) implements PollOutcome { }

    record LoggedIn(Session session) implements PollOutcome { }
}
