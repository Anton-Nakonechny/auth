package com.auth.token;

import java.sql.Timestamp;
import java.time.Clock;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * Daily cleanup of expired or revoked tokens and abandoned device logins. Used-but-unexpired
 * refresh tokens stay until they expire, so reuse detection keeps working for their lifetime.
 * An expired access token stays while the refresh token issued with it is still live: logout
 * finds the session through the access token, so sweeping it would make logout a no-op.
 */
@Component
public class ExpiredTokenSweeper {

    private static final Logger log = LoggerFactory.getLogger(ExpiredTokenSweeper.class);

    private final JdbcTemplate jdbc;
    private final Clock clock;

    public ExpiredTokenSweeper(JdbcTemplate jdbc, Clock clock) {
        this.jdbc = jdbc;
        this.clock = clock;
    }

    @Scheduled(cron = "${auth.sweep-cron:0 0 3 * * *}")
    @Transactional
    public void sweep() {
        var now = Timestamp.from(clock.instant());
        var tokens = jdbc.update("""
                delete from auth_token t
                where t.revoked_at is not null
                   or (t.expires_at <= ? and not (t.kind = 'ACCESS' and exists (
                        select 1 from auth_token r
                        where r.kind = 'REFRESH' and r.family_id = t.family_id and r.created_at = t.created_at
                          and r.used_at is null and r.revoked_at is null and r.expires_at > ?)))""", now, now);
        var logins = jdbc.update("delete from device_login where expires_at <= ?", now);
        log.info("Swept {} tokens and {} device logins", tokens, logins);
    }
}
