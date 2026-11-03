package com.auth.user;

import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import com.auth.config.AuthProperties;
import com.auth.google.GoogleIdentity;

/**
 * Maps a verified Google identity to an {@code app_user}: by {@code (google, sub)} first,
 * then by the same verified email (linking a second identity), else a new user.
 */
@Component
public class IdentityLinker {

    private static final String PROVIDER = "google";

    private final JdbcTemplate jdbc;
    private final Set<String> bootstrapAdminEmails;

    public IdentityLinker(JdbcTemplate jdbc, AuthProperties properties) {
        this.jdbc = jdbc;
        this.bootstrapAdminEmails = properties.bootstrapAdminEmails().stream()
                .map(IdentityLinker::normalize)
                .collect(Collectors.toUnmodifiableSet());
    }

    /** Throws before any write, and must not mark the caller's transaction rollback-only (the device row delete must commit). */
    @Transactional(noRollbackFor = UnverifiedEmailException.class)
    public AppUser link(GoogleIdentity identity) {
        if (!identity.emailVerified()) throw new UnverifiedEmailException();
        var email = normalize(identity.email());
        var userId = jdbc.query("select user_id from user_identity where provider = ? and subject = ?",
                        (rs, i) -> rs.getObject(1, UUID.class), PROVIDER, identity.subject())
                .stream().findFirst()
                .map(id -> updateEmail(id, identity.subject(), email))
                .orElseGet(() -> linkNewIdentity(identity.subject(), email));
        if (bootstrapAdminEmails.contains(email))
            jdbc.update("insert into user_role (user_id, role) values (?, 'ADMIN') on conflict do nothing", userId);
        return new AppUser(userId, email);
    }

    private UUID updateEmail(UUID userId, String subject, String email) {
        jdbc.update("update app_user set email = ? where id = ? and email <> ?", email, userId, email);
        jdbc.update("update user_identity set email = ? where provider = ? and subject = ? and email <> ?",
                email, PROVIDER, subject, email);
        return userId;
    }

    private UUID linkNewIdentity(String subject, String email) {
        var userId = jdbc.query("select id from app_user where email = ?", (rs, i) -> rs.getObject(1, UUID.class), email)
                .stream().findFirst()
                .orElseGet(() -> createUser(email));
        jdbc.update("insert into user_identity (provider, subject, user_id, email) values (?, ?, ?, ?)",
                PROVIDER, subject, userId, email);
        return userId;
    }

    private UUID createUser(String email) {
        var userId = UUID.randomUUID();
        jdbc.update("insert into app_user (id, email) values (?, ?)", userId, email);
        return userId;
    }

    private static String normalize(String email) {
        return email.trim().toLowerCase(Locale.ROOT);
    }
}
