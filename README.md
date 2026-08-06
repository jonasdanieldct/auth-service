# AuthService

The library system's OAuth2 Authorization Server. Its only job is to check a member's
credentials and, if valid, issue a signed access token — it never owns membership data (name,
address, membership status stay in [member-service](../member-service)). member-service and
sibling services ([BookService](../book-service), LoanService (planned), ...) validate tokens as **Resource Servers**
by fetching this service's public JWKS — no network call back here per request.

member-service now enforces this for writes: `POST /api/members` requires a bearer token whose
`roles` claim includes `ROLE_STAFF` (see its README's "Authentication" section). Every `AppUser`
here has a `role` (`MEMBER` or `STAFF`, see `entity/AppUserRole`) that ends up in that claim via
an `OAuth2TokenCustomizer` in `AuthorizationServerConfig` — self-registered users are always
`MEMBER`; the one seeded `STAFF` login is described below.

- Runs on port **9000** by default — the conventional Authorization Server port in Spring's own
  samples, distinct from member-service's 8081/808x resource-server range.
- Uses Postgres for both `dev` (active by default) and `prod` profiles, purely to store login
  credentials (`app_users`: email + password hash) — a `docker-compose.yml` runs it locally on
  host port 5433 (so it doesn't clash with member-service's Postgres on 5432).
- Schema is managed by [Flyway](https://flywaydb.org/) migrations in
  `src/main/resources/db/migration`. Hibernate's `ddl-auto` is `validate`, same as member-service.

## Why a custom grant?

Password login is normally OAuth2's Resource Owner Password Credentials (ROPC) grant, but it's
deprecated in OAuth 2.1 and [Spring Authorization
Server](https://spring.io/projects/spring-authorization-server) doesn't support it out of the
box. This service adds it back as a genuine `grant_type=password` on the real `/oauth2/token`
endpoint via a custom `AuthenticationConverter`/`AuthenticationProvider`
(`src/main/java/com/library/authservice/grant`), registered into
`OAuth2AuthorizationServerConfigurer` in `AuthorizationServerConfig`. This is acceptable here
specifically because the only registered client (`library-app`) is a **trusted first-party**
client — the library system's own apps, not a third party — which is the scenario ROPC was
originally meant for.

## Build

```bash
./gradlew build
```

## Run

Start a local Postgres and apply migrations:

```bash
docker compose up -d
```

Then run the service (uses the `dev` profile by default):

```bash
./gradlew bootRun
```

The service starts at `http://localhost:9000`.

To run against a different Postgres (e.g. a `prod`-like setup):

```bash
SPRING_PROFILES_ACTIVE=prod DB_USERNAME=auth_service DB_PASSWORD=changeme ./gradlew bootRun
```

## API

| Method | Path | Description |
|---|---|---|
| POST | `/api/users/register` | Create login credentials (email + password) for a member — 404 if no Member with that email exists in member-service, 409 if credentials already exist for it |
| POST | `/api/users/register-staff` | Create another STAFF login — requires a caller already authenticated as staff (`ROLE_STAFF`), 409 if the email is already registered |
| POST | `/oauth2/token` | Custom `grant_type=password` — exchange email/password for an access token |
| GET | `/oauth2/jwks` | Public key set (built into Spring Authorization Server) for resource servers to validate tokens |

### Cross-service check on registration

`POST /api/users/register` calls member-service (`GET /api/members?email=`, see
`client/MemberServiceRestClient`) before creating credentials, to make sure the email actually
belongs to a real library member — otherwise anyone could register and get a valid access token
for an identity that doesn't exist. This is the one point where auth-service and member-service
are **not** loosely coupled: auth-service needs member-service reachable to register a new user
(configured via `member-service.base-url`, default `http://localhost:8081`). Token issuance and
validation afterwards stay fully decoupled — this check only happens at registration time.

This call (`GET /api/members?email=`) isn't gated on member-service's side — only `POST` is — so
it works unauthenticated. It carries a bearer token anyway (auth-service authenticates to
member-service as itself, via a second registered client `auth-service` / `client_credentials`,
scope `internal.read`, see `AuthorizationServerConfig`; `OAuth2ClientConfig` wires up an
`OAuth2AuthorizedClientManager` that fetches and caches this machine-to-machine token, and
`MemberServiceRestClient` attaches it via a `RestClient` interceptor) — mainly so this path keeps
working the moment `GET` also becomes gated, without another round of changes here.

### Bootstrapping: staff vs. members

`POST /api/members` needing `ROLE_STAFF` creates a chicken-and-egg problem: no Member can be
created without a staff token, but every login here (other than staff) requires a Member to
already exist. `StaffUserSeeder` breaks that by inserting one `STAFF` `AppUser` directly into
`app_users` on startup — bypassing `/api/users/register` and its member-existence check entirely,
since staff aren't members. That's `librarian@example.com` / `changeme123`, a dev-only seeded
credential like the ones below. A librarian logs in with it via the normal password grant, uses
that token to `POST /api/members`, and only then can the new member self-register their own
(`ROLE_MEMBER`) login via `/api/users/register`.

Additional staff logins go through `/api/users/register-staff` instead of the seeder — it's the
same shape as `/api/users/register` (email + password in, credentials out) but always sets
`role: STAFF` and skips the member-service check, gated behind `DefaultSecurityConfig` requiring
the caller's own token already carry `ROLE_STAFF`. So the seeded account is only ever needed once,
to bootstrap the very first staff login.

### Example requests

```bash
# Register credentials for a member (email should match an existing member-service Member)
curl -X POST http://localhost:9000/api/users/register \
  -H "Content-Type: application/json" \
  -d '{"email":"jane@example.com","password":"changeme123"}'

# Log in — client is the seeded first-party app "library-app", authenticated via HTTP Basic
curl -X POST http://localhost:9000/oauth2/token \
  -u "library-app:library-app-secret" \
  -d "grant_type=password&username=jane@example.com&password=changeme123"

# -> { "access_token": "eyJ...", "token_type": "Bearer", "expires_in": 3600, "refresh_token": "..." }

# Log in as the seeded staff account, then register a second staff login with that token
STAFF_TOKEN=$(curl -s -X POST http://localhost:9000/oauth2/token \
  -u "library-app:library-app-secret" \
  -d "grant_type=password&username=librarian@example.com&password=changeme123" | jq -r .access_token)

curl -X POST http://localhost:9000/api/users/register-staff \
  -H "Authorization: Bearer $STAFF_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"email":"new-staff@example.com","password":"changeme123"}'

# Fetch the public keys used to verify tokens
curl http://localhost:9000/oauth2/jwks

# Re-registering the same email returns 409 Conflict
```

The seeded client credentials (`library-app` / `library-app-secret`, `auth-service` /
`auth-service-secret`), the seeded staff login (`librarian@example.com` / `changeme123`), and the
RSA signing key (generated fresh on every startup — fine for dev, since resource servers just
refetch `/oauth2/jwks`, but revisit with a persisted/rotated key store before any real production
use) are all dev-only defaults, same spirit as member-service's `changeme` Postgres password.

## Not yet wired up

There's no client for third-party or public apps yet. Only `POST /api/members` checks role —
`GET`/`PUT`/`DELETE` on member-service are still open to any caller, staff or not. There's also no
way to *demote* staff, deactivate an account, or promote an existing `MEMBER` to `STAFF` (only
fresh staff logins via `/api/users/register-staff`). Bruno requests for this service live in
`bruno/auth-service/`.
