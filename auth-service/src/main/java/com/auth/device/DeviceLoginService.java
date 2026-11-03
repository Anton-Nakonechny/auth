package com.auth.device;

import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

import com.auth.google.DeviceResult;
import com.auth.google.GoogleAuthException;
import com.auth.google.GoogleIdentity;
import com.auth.google.GoogleDeviceGateway;
import com.auth.token.Session;
import com.auth.token.TokenService;
import com.auth.user.IdentityLinker;
import com.auth.user.UnverifiedEmailException;

/**
 * Pending device logins live in {@code device_login}. The browser polls freely; Google is
 * only asked once {@code next_poll_at} has passed, which honours its interval and
 * {@code slow_down} (RFC 8628 §3.5: widen the interval by 5 s).
 *
 * <p>Once Google approves, its device code is spent: the row is deleted whatever happens next,
 * and a failure while linking the user rolls back only to a savepoint and answers "start again".
 */
@Service
public class DeviceLoginService {

    private static final Logger log = LoggerFactory.getLogger(DeviceLoginService.class);
    private static final Duration SLOW_DOWN_STEP = Duration.ofSeconds(5);
    private static final String GONE = "Login code expired or was denied, start again";

    private final JdbcTemplate jdbc;
    private final GoogleDeviceGateway google;
    private final IdentityLinker linker;
    private final TokenService tokens;
    private final TransactionTemplate savepoint;
    private final Clock clock;

    public DeviceLoginService(JdbcTemplate jdbc, GoogleDeviceGateway google, IdentityLinker linker, TokenService tokens,
                              PlatformTransactionManager transactionManager, Clock clock) {
        this.jdbc = jdbc;
        this.google = google;
        this.linker = linker;
        this.tokens = tokens;
        this.savepoint = new TransactionTemplate(transactionManager);
        this.savepoint.setPropagationBehavior(TransactionDefinition.PROPAGATION_NESTED);
        this.clock = clock;
    }

    public DeviceStart start() {
        var authorization = google.start();
        var now = now();
        var loginId = UUID.randomUUID();
        var expiresAt = now.plus(authorization.expiresIn());
        jdbc.update("""
                        insert into device_login (login_id, device_code, user_code, verification_url, interval_seconds, next_poll_at, expires_at)
                        values (?, ?, ?, ?, ?, ?, ?)""",
                loginId, authorization.deviceCode(), authorization.userCode(), authorization.verificationUrl(),
                authorization.interval().toSeconds(), Timestamp.from(now), Timestamp.from(expiresAt));
        return new DeviceStart(loginId, authorization.userCode(), authorization.verificationUrl(), expiresAt, authorization.interval().toSeconds());
    }

    /**
     * The row lock serialises concurrent polls of one login, so Google is asked at most once per interval.
     * {@code next_poll_at} moves before Google is asked and survives a {@link GoogleAuthException}, so a
     * failing Google is not retried on every browser poll.
     */
    @Transactional(noRollbackFor = {UnverifiedEmailException.class, GoogleAuthException.class})
    public PollOutcome poll(UUID loginId) {
        var now = now();
        var pending = jdbc.query(
                        "select device_code, interval_seconds, next_poll_at, expires_at from device_login where login_id = ? for update",
                        (rs, i) -> new PendingLogin(rs.getString(1), rs.getInt(2), rs.getTimestamp(3).toInstant(), rs.getTimestamp(4).toInstant()),
                        loginId)
                .stream().findFirst();
        if (pending.isEmpty()) return new PollOutcome.Gone(GONE);
        var login = pending.get();
        if (login.expiresAt().compareTo(now) <= 0) return gone(loginId);
        if (now.isBefore(login.nextPollAt())) return new PollOutcome.Waiting("pending", login.intervalSeconds());

        waitAgain(loginId, "pending", login.intervalSeconds(), now);
        return switch (google.poll(login.deviceCode())) {
            case DeviceResult.Pending p -> new PollOutcome.Waiting("pending", login.intervalSeconds());
            case DeviceResult.SlowDown s -> waitAgain(loginId, "slow_down", login.intervalSeconds() + SLOW_DOWN_STEP.toSeconds(), now);
            case DeviceResult.Denied d -> gone(loginId);
            case DeviceResult.Expired e -> gone(loginId);
            case DeviceResult.Success success -> {
                delete(loginId);
                yield logIn(success.identity());
            }
        };
    }

    private PollOutcome logIn(GoogleIdentity identity) {
        try {
            return savepoint.execute(status -> {
                var user = linker.link(identity);
                return new PollOutcome.LoggedIn(new Session(tokens.issuePair(user.id(), UUID.randomUUID()), user));
            });
        } catch (UnverifiedEmailException e) {
            throw e;
        } catch (RuntimeException e) {
            log.warn("Sign-in failed after Google approved it", e);
            return new PollOutcome.Gone(GONE);
        }
    }

    private PollOutcome waitAgain(UUID loginId, String status, long intervalSeconds, Instant now) {
        jdbc.update("update device_login set interval_seconds = ?, next_poll_at = ? where login_id = ?",
                intervalSeconds, Timestamp.from(now.plusSeconds(intervalSeconds)), loginId);
        return new PollOutcome.Waiting(status, intervalSeconds);
    }

    private PollOutcome gone(UUID loginId) {
        delete(loginId);
        return new PollOutcome.Gone(GONE);
    }

    private void delete(UUID loginId) {
        jdbc.update("delete from device_login where login_id = ?", loginId);
    }

    private Instant now() {
        return clock.instant().truncatedTo(ChronoUnit.MICROS);
    }

    private record PendingLogin(String deviceCode, long intervalSeconds, Instant nextPollAt, Instant expiresAt) { }
}
