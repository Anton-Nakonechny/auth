package com.auth.token;

import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.auth.config.AuthProperties;
import com.auth.user.AppUser;

/**
 * Opaque access/refresh tokens. A login session is one {@code family_id}; every refresh
 * rotates the pair inside the family, and presenting an already-rotated refresh token
 * (reuse ⇒ likely stolen) revokes the whole family — unless it is repeated within
 * {@code refresh-reuse-grace} of its first use (two tabs, a retry after a timeout), which gets
 * a fresh pair in the same family.
 */
@Service
public class TokenService {

    private final JdbcTemplate jdbc;
    private final TokenGenerator generator;
    private final TokenHasher hasher;
    private final AuthProperties.Token ttl;
    private final Clock clock;

    public TokenService(JdbcTemplate jdbc, TokenGenerator generator, TokenHasher hasher, AuthProperties properties, Clock clock) {
        this.jdbc = jdbc;
        this.generator = generator;
        this.hasher = hasher;
        this.ttl = properties.token();
        this.clock = clock;
    }

    @Transactional
    public TokenPair issuePair(UUID userId, UUID familyId) {
        var now = now();
        var access = generator.generate();
        var refresh = generator.generate();
        var accessExpiresAt = now.plus(ttl.accessTtl());
        var refreshExpiresAt = now.plus(ttl.refreshTtl());
        insert(access, "ACCESS", userId, familyId, now, accessExpiresAt);
        insert(refresh, "REFRESH", userId, familyId, now, refreshExpiresAt);
        return new TokenPair(access, accessExpiresAt, refresh, refreshExpiresAt);
    }

    public Optional<AccessPrincipal> resolveAccess(String rawAccess) {
        return jdbc.query("""
                        select u.id, u.email, t.expires_at from auth_token t join app_user u on u.id = t.user_id
                        where t.token_hash = ? and t.kind = 'ACCESS' and t.revoked_at is null and t.expires_at > ?""",
                        (rs, i) -> {
                            var user = new AppUser(rs.getObject(1, UUID.class), rs.getString(2));
                            return new AccessPrincipal(user, roles(user.id()), rs.getTimestamp(3).toInstant());
                        },
                        hasher.hash(rawAccess), Timestamp.from(now()))
                .stream().findFirst();
    }

    /** Rotates a valid, unused refresh token. Empty means 401; a reused token past the grace window also revokes its family. */
    @Transactional
    public Optional<Session> refresh(String rawRefresh) {
        var now = now();
        var row = jdbc.query("""
                        select t.user_id, u.email, t.family_id, t.expires_at, t.used_at, t.revoked_at
                        from auth_token t join app_user u on u.id = t.user_id
                        where t.token_hash = ? and t.kind = 'REFRESH' for update of t""",
                        (rs, i) -> new RefreshRow(
                                new AppUser(rs.getObject(1, UUID.class), rs.getString(2)),
                                rs.getObject(3, UUID.class),
                                rs.getTimestamp(4).toInstant(),
                                Optional.ofNullable(rs.getTimestamp(5)).map(Timestamp::toInstant),
                                rs.getTimestamp(6) != null),
                        hasher.hash(rawRefresh))
                .stream().findFirst();
        if (row.isEmpty()) return Optional.empty();
        var token = row.get();
        if (token.revoked()) return Optional.empty();
        if (token.usedAt().isPresent()) {
            if (now.isBefore(token.usedAt().get().plus(ttl.refreshReuseGrace())))
                return Optional.of(new Session(issuePair(token.user().id(), token.familyId()), token.user()));
            revokeFamily(token.familyId(), now);
            jdbc.update("insert into auth_audit (subject_user_id, action, detail) values (?, 'REFRESH_REUSE', cast(? as jsonb))",
                    token.user().id(), "{\"familyId\":\"" + token.familyId() + "\"}");
            return Optional.empty();
        }
        if (now.isBefore(token.expiresAt())) {
            jdbc.update("update auth_token set used_at = ? where token_hash = ?", Timestamp.from(now), hasher.hash(rawRefresh));
            return Optional.of(new Session(issuePair(token.user().id(), token.familyId()), token.user()));
        }
        return Optional.empty();
    }

    /** Revokes the access token's whole family (access + refresh). Unknown tokens are a no-op. */
    @Transactional
    public void logout(String rawAccess) {
        jdbc.query("select family_id from auth_token where token_hash = ? and kind = 'ACCESS'",
                        (rs, i) -> rs.getObject(1, UUID.class), hasher.hash(rawAccess))
                .stream().findFirst()
                .ifPresent(familyId -> revokeFamily(familyId, now()));
    }

    private void revokeFamily(UUID familyId, Instant now) {
        jdbc.update("update auth_token set revoked_at = ? where family_id = ? and revoked_at is null", Timestamp.from(now), familyId);
    }

    private List<String> roles(UUID userId) {
        return jdbc.queryForList("select role from user_role where user_id = ? order by role", String.class, userId);
    }

    private void insert(String raw, String kind, UUID userId, UUID familyId, Instant now, Instant expiresAt) {
        jdbc.update("insert into auth_token (token_hash, kind, user_id, family_id, created_at, expires_at) values (?, ?, ?, ?, ?, ?)",
                hasher.hash(raw), kind, userId, familyId, Timestamp.from(now), Timestamp.from(expiresAt));
    }

    /** Truncated to Postgres' microsecond precision so issued and re-read timestamps compare equal. */
    private Instant now() {
        return clock.instant().truncatedTo(ChronoUnit.MICROS);
    }

    private record RefreshRow(AppUser user, UUID familyId, Instant expiresAt, Optional<Instant> usedAt, boolean revoked) { }
}
