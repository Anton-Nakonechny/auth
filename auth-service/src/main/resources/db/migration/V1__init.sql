create table app_user (
  id          uuid primary key,
  email       text not null unique,
  created_at  timestamptz not null default now()
);
create table user_identity (            -- one row per login method
  provider    text not null,             -- 'google' (later: 'password', 'github')
  subject     text not null,             -- Google 'sub'
  user_id     uuid not null references app_user(id) on delete cascade,
  email       text not null,
  created_at  timestamptz not null default now(),
  primary key (provider, subject)
);
create table auth_token (
  token_hash  bytea primary key,         -- SHA-256(pepper || raw token)
  kind        text not null check (kind in ('ACCESS','REFRESH')),
  user_id     uuid not null references app_user(id) on delete cascade,
  family_id   uuid not null,             -- one login session = one family
  created_at  timestamptz not null default now(),
  expires_at  timestamptz not null,
  used_at     timestamptz,               -- refresh only: set when rotated
  revoked_at  timestamptz
);
create index auth_token_family_idx on auth_token(family_id);
-- Ready for impersonation later (unused in phase 1):
alter table auth_token add column actor_user_id uuid references app_user(id) on delete cascade; -- null = normal login
create table user_role (
  user_id uuid not null references app_user(id) on delete cascade,
  role    text not null check (role in ('ADMIN')),
  primary key (user_id, role)
);
create table auth_audit (
  id bigserial primary key, at timestamptz not null default now(),
  actor_user_id uuid, subject_user_id uuid, action text not null, detail jsonb
);
create table device_login (              -- pending device-flow logins
  login_id         uuid primary key,     -- what the browser sees
  device_code      text not null,        -- Google secret, never leaves the server
  user_code        text not null,
  verification_url text not null,
  interval_seconds int not null,
  next_poll_at     timestamptz not null,
  expires_at       timestamptz not null
);
