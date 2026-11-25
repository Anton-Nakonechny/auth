# CLAUDE.md

Guidance for Claude Code when working in this repository.

## What this is

Shared Google sign-in for LAN apps. Uses Google's OAuth **device flow** ("TVs and
Limited Input devices" client) because the apps are reached over plain `http://` on a
local hostname, which Google's redirect flow rejects.

Multi-module Maven build (parent `com.auth:auth-parent:0.1.1`, Java 21, **Spring Boot
3.4.x baseline** — the library must run on consumer apps on Boot 3.4 and 3.5):

- **`auth-service`** — Spring Boot REST service, port 9997, LAN-internal. The only
  component that talks to Postgres or Google.
- **`auth-client`** — plain library jar with Boot auto-configuration (no Spring
  Security) that consumer apps depend on: Bearer filter, cached token validation
  against auth-service, optional same-origin `/api/auth/*` proxy (no CORS anywhere).

## Commands

```bash
docker compose up -d     # local Postgres 17 on :5434 for ./run.sh; tests don't need it
mvn test                 # whole reactor; auth-service tests start Postgres via Testcontainers (Docker must run)
mvn install              # publishes com.auth:auth-client:0.1.1 to the local Maven repo for consumer apps
./run.sh                 # auth-service on 9997
mvn -pl auth-service test -Dtest=AuthApiTest#me_validAccess_returnsUser   # single test
```

First run: `cp auth-service/src/main/resources/application.yml.example auth-service/src/main/resources/application.yml`
and `cp .env.key.example .env.key`, then fill in the Google client id/secret and a pepper.

Docker gotcha: Boot 3.4.8 manages Testcontainers 1.20.6, whose docker-java speaks API 1.32;
Docker Engine 29 rejects anything below 1.41. The parent pom pins
`testcontainers.version` 1.21.4 — don't drop it.

## Security

Never commit `.env.key` or `auth-service/src/main/resources/application.yml` (both
gitignored). Templates: `.env.key.example`, `application.yml.example`. `.env.key` is a
`.properties` file loaded through `spring.config.import`, so keys are property names
(`auth.google.client-id`, `auth.google.client-secret`, `auth.token.pepper`).

Token lifecycle rules the tests pin down: the sweeper keeps an expired access row while the
refresh token issued with it (same family + `created_at`) is live, because logout finds the
session through the access token; a refresh token repeated within `auth.token.refresh-reuse-grace`
(10s) gets a new pair instead of revoking the family; once Google approves a device login the
row is deleted even if linking fails (savepoint → 410, never a 502 loop on a spent code).
Google calls, and the ID-token check (a cert fetch on cache miss), each time out after
`auth.google.timeout` (10s) — `poll` holds a row lock meanwhile. `poll` moves `next_poll_at`
before asking Google and keeps it on a Google error, so a failing Google isn't retried every
browser poll; `invalid_grant` (a spent code) maps to 410. The proxy's read timeout is
`auth.client.timeout` + 30s, so it outlasts auth-service's slowest poll.

Tokens are 32 `SecureRandom` bytes, base64url. The database stores only
`SHA-256(pepper ‖ token)` — never a raw token, never Google's `device_code` outside
the `device_login` row. Changing the pepper invalidates every token.

## Testing approach (TDD)

TDD is the default: **Red → Green → Refactor**. Propose each test and wait for
confirmation before writing the implementation that makes it pass. JUnit 5; test
methods named `methodName_condition_expectedBehavior`.

- `auth-service` `AuthApiTest` — black-box E2E (`@SpringBootTest(RANDOM_PORT)` +
  `TestRestTemplate`) against a real Postgres from **Testcontainers** (`@ServiceConnection`).
  The one faked boundary is `@MockitoBean GoogleDeviceGateway`. Prefer extending this
  suite over mock-heavy unit tests.
- Unit tests only for self-contained logic and boundary classes: `TokenGenerator`,
  `TokenHasher`, `GoogleDeviceGateway` (in-process `com.sun.net.httpserver.HttpServer`
  standing in for Google, test RSA key for the ID-token verifier).
- `auth-client` — `AuthClientTest` (`AuthClient` against the in-process `FakeAuthService`),
  `AuthClientWebTest` (a consumer app in its own package `com.auth.client.consumer` on the
  auto-configuration: filter, `Optional<AuthenticatedUser>` resolver, proxy), and
  `AuthClientAutoConfigurationTest` (`WebApplicationContextRunner`). Nothing in `com.auth.client`
  is a scannable component — the proxy is a `RouterFunction` bean only the auto-configuration
  registers, so `proxy.enabled=false` holds even when a consumer's scan covers `com.auth`.

## auth-client contract (what consumers rely on)

- Active only in a servlet app with `auth.client.base-url` set; `auth.client.cache-ttl` (60s),
  `auth.client.timeout` (5s), `auth.client.proxy.enabled` (false).
- `BearerAuthFilter`: no / non-Bearer `Authorization` → anonymous pass-through; valid → request
  attribute `AuthenticatedUser.REQUEST_ATTRIBUTE`; rejected → 401 `{"message":"Session expired"}`;
  auth-service down or answering an unreadable 200 → 503. Skips `/api/auth/*` so the proxy can forward stale tokens (logout).
- Controllers take `Optional<AuthenticatedUser>`; `AuthenticatedUser.from(request)` for filters;
  `AuthenticatedUser.current()` (via `RequestContextHolder`) where no request is at hand — empty off
  the request thread, so pass ids explicitly into `@Async`/executor work.
- `AuthClient.authenticate(token)` caches accepted tokens only (never 401s), capped at the
  token's own `expiresAt`; `evict(token)` on proxied logout. Consumers' tests `@MockitoBean` it.
