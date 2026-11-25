package com.auth.client.consumer;

import java.util.Optional;

import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import com.auth.client.AuthenticatedUser;

/** A consumer app in its own package — like a real consumer, it never component-scans com.auth.client. */
@SpringBootApplication
public class ConsumerApp {

    @RestController
    static class WhoAmIController {

        @GetMapping("/whoami")
        String whoami(Optional<AuthenticatedUser> user) {
            return describe(user);
        }

        /** No request parameter — the user comes from {@link AuthenticatedUser#current()}, as in a service bean. */
        @GetMapping("/whoami-current")
        String whoamiCurrent() {
            return describe(AuthenticatedUser.current());
        }

        private static String describe(Optional<AuthenticatedUser> user) {
            return user.map(u -> u.id() + " " + u.email()).orElse("anonymous");
        }
    }
}
