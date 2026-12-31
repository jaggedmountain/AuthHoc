# AuthHoc — deployment & configuration reference

AuthHoc is one ASP.NET Core process: Kestrel, an embedded database provider, no Node at runtime. Run it
with `dotnet`, in the container built from [`Dockerfile`](Dockerfile), or behind nginx/Traefik. This
document is the complete reference; the root [`README.md`](../README.md) has the short version, and
[`INFRA-AS-CODE.md`](INFRA-AS-CODE.md) is the path through it for declaring a deployment in a repository.

Contents

1. [Running it](#1-running-it)
2. [Configuration keys](#2-configuration-keys)
3. [Database connection strings](#3-database-connection-strings)
4. [Seeding](#4-seeding)
4a. [Schema and migrations](#4a-schema-and-migrations)
5. [Signing keys and rotation](#5-signing-keys-and-rotation)
6. [The data-at-rest key (the one secret to keep)](#6-the-data-at-rest-key-the-one-secret-to-keep)
7. [Reverse proxies, forwarded headers, PathBase](#7-reverse-proxies-forwarded-headers-pathbase)
8. [Certificate modes](#8-certificate-modes)
9. [Passkeys](#9-passkeys)
10. [Registration and invitations](#10-registration-and-invitations)
11. [Device flow](#11-device-flow)
11a. [Client logout: front-channel and back-channel](#11a-client-logout-front-channel-and-back-channel)
12. [Claims API](#12-claims-api)
13. [Admin API](#13-admin-api)
14. [Files in this directory](#14-files-in-this-directory)

---

## 1. Running it

### `dotnet run`

```bash
dotnet run --project src/AuthHoc                      # Development: http://localhost:5000, memory://, seeds seed.example.json
ASPNETCORE_ENVIRONMENT=Production \
Database__ConnectionString='postgres://authhoc:pw@localhost:5432/authhoc?sslmode=disable' \
Seed__File=/etc/authhoc/seed.json \
dotnet src/AuthHoc/bin/Release/net10.0/publish/AuthHoc.dll
```

`Development` loads `appsettings.Development.json` (`Seed:File=seed.example.json`, `Oidc:RequireHttps=false`).
Any other environment uses `appsettings.json` alone: HTTPS required, nothing seeded, in-memory database.

### Docker

```bash
docker build -f deploy/Dockerfile -t authhoc .        # context = repository root; ~460 MB image
docker run -d --name authhoc -p 8080:8080 \
  -e ASPNETCORE_ENVIRONMENT=Development \
  -e DataAtRest__EncryptionKey="$(openssl rand -base64 32)" \
  authhoc
```

The image runs as the non-root `app` user (uid 1654), listens on `8080`, and has a `HEALTHCHECK` that
probes `/.well-known/openid-configuration` every 30 s using bash's `/dev/tcp` (the aspnet base image has
no curl/wget). Startup to first 200 is about two seconds.

Build details: stage 1 (`node:24-alpine`) compiles Tailwind from `Styles/app.css` + `Pages/**`; stage 2
(`dotnet/sdk:10.0`) publishes with `-p:SkipTailwind=true` and the CSS copied in; stage 3
(`dotnet/aspnet:10.0`) holds only the published output. Stages 1 and 2 run on the build machine's own
architecture and publish for the target's, so `docker buildx build --platform linux/amd64,linux/arm64`
compiles natively for both; `--build-arg VERSION=1.2.3` stamps the assembly. `.dockerignore` at the repo root keeps `.git`,
`bin/obj`, `node_modules`, tests and docs out of the context.

### Docker Compose

```bash
docker compose -f deploy/docker-compose.yml up --build            # in-memory, seeded, port 8080
docker compose -f deploy/docker-compose.postgres.yml up --build   # + postgres:17 with a healthcheck
```

Data-protection keys live in the database (section 6), so neither file mounts a volume for them. The postgres file is standalone
(no `-f docker-compose.yml` needed); AuthHoc waits for `pg_isready` before starting and creates the
schema on first run. Both set `ASPNETCORE_ENVIRONMENT=Development` so the sample seed loads and plain
HTTP works — remove that for anything real.

### Kubernetes (Helm)

The chart is in [`helm/authhoc-chart`](helm/authhoc-chart); each release also publishes it to Docker Hub
next to the image, pinned to that image's version.

```bash
helm install authhoc oci://registry-1.docker.io/<namespace>/authhoc-chart --version 1.2.3 \
  --set database.connectionString='postgres://authhoc:pw@db:5432/authhoc' \
  --set dataAtRest.encryptionKey="$(openssl rand -base64 32)" \
  --set ingress.enabled=true --set ingress.hosts[0].host=auth.example.com
```

[`values.yaml`](helm/authhoc-chart/values.yaml) documents every value. In brief:

- **Settings** go in `config`, as configuration keys with `__` (`Oidc__Issuer: https://auth.example.com`).
  `Proxy__UseForwardedHeaders` is on, for the ingress.
- **Secrets**: `database.connectionString` and `dataAtRest.encryptionKey` land in a Secret the chart writes,
  or point `existingSecret` at a Secret managed elsewhere (keys `connection` and `data-key`).
- **Seed**: `seed.content` (YAML, rendered to JSON) or `seed.existingConfigMap`; client secrets it reads with
  `FromFile` come from `seed.clientSecrets.existingSecret`, mounted at `/run/secrets`.
- **Several replicas** need a real database, and with a seed, `initJob.enabled=true`: a pre-install /
  pre-upgrade hook Job runs `Database:InitOnly` once, before any pod rolls, and the pods start without the seed
  ([INFRA-AS-CODE §7](INFRA-AS-CODE.md#7-deploying-it)).
- **Probes** read the discovery document. Once `AllowedHosts` lists domains, set `probes.host` to one of
  them, or host filtering turns away the kubelet, which addresses the pod by IP.
- Pods run as uid 1654 with a read-only root filesystem, no capabilities and no service-account token.

Configurations that can't work fail at `helm install` with the reason, rather than in a crash loop: several
replicas on the in-memory database, a real database without the data-at-rest key, a seed raced by several
replicas, `AllowedHosts` without `probes.host`.

---

## 2. Configuration keys

Configuration is standard ASP.NET Core: `appsettings.json`, `appsettings.{Environment}.json`, then
environment variables (`__` separates levels: `Oidc__Path`, `Proxy__KnownProxies__0`), then command-line
(`--Oidc:Path=/oauth`). `src/AuthHoc/appsettings.example.jsonc` is the same table with comments, in
JSON layout.

| Key | Default | Purpose |
|---|---|---|
| `PathBase` | `""` | Virtual directory when hosted under a sub-path (`/auth`). Affects routes, derived issuer, redirects |
| `AllowedHosts` | `*` | Hosts the server answers for, `;`-separated, `*.example.com` wildcards allowed. Also bounds `X-Forwarded-Host`. Behind a proxy `*` is fine (the proxy routes only its domains); exposed directly outside Development, `*` is refused unless `Oidc:Issuer` is set |
| `Database:ConnectionString` | `memory://authhoc` | `memory://name`, `postgres://…`, `sqlserver://…`, or a native string with `Provider` (section 3) |
| `Database:Provider` | null | `InMemory` / `PostgreSQL` / `SqlServer` — only when the connection string has no scheme |
| `Database:MigrateOnly` | `false` | Apply migrations and exit — schema only, no seed, no secrets (section 4a) |
| `Database:InitOnly` | `false` | Migrate + import seed, then exit 0 |
| `DataAtRest:EncryptionKey` | null | **Required** with a real database. 32 bytes base64; wraps TOTP secrets, signing keys and the Data Protection ring (section 6) |
| `DataAtRest:PreviousEncryptionKeys` | `[]` | Keys this deployment used before; values under one are re-wrapped at startup |
| `DataAtRest:KeysOnFileSystem` | `false` | Keep the Data Protection ring on disk instead of in the database |
| `Seed:File` | null | Seed JSON path, relative to the content root (section 4) |
| `Seed:Inline` | null | Same shape bound from configuration; merged with `File` |
| `Oidc:Path` | `/oidc` | Prefix for `authorize`, `token`, `userinfo`, `endsession`. Well-known routes are always at root |
| `Oidc:Issuer` | null | Fixed issuer URL. Null derives `scheme://host{PathBase}` per request (one issuer per host). Exposed directly, `AllowedHosts` must then list the hosts |
| `Oidc:KeyLifetimeDays` | `90` | Auto-generated RSA keys rotate at half of this (section 5) |
| `Oidc:SigningKeyFile` | null | PEM private key to sign with instead of generated keys; disables rotation |
| `Oidc:DiscoveryCacheMinutes` | `60` | In-memory cache of the discovery document, per issuer |
| `Oidc:DeviceCodeLifetimeMinutes` | `10` | How long a device code and its user code stay valid (RFC 8628 `expires_in`) |
| `Oidc:DevicePollIntervalSeconds` | `5` | Minimum gap between device polls; faster earns `slow_down` |
| `Oidc:DeviceVerificationPath` | `/Device` | Page where the user types the code shown on the device |
| `Oidc:RequireHttps` | `true` | Secure session cookie, https in metadata. `Development` sets `false` |
| `Authentication:CookieLifetimeMinutes` | `480` | Session cookie lifetime, sliding |
| `Authentication:RequireTotp` | `false` | Every session must be two-factor — see §9a |
| `Authentication:Password:MinLength` | `12` | Enforced when a password is set |
| `Authentication:Certificate:Mode` | `None` | `None` / `Kestrel` / `Header` (section 8) |
| `Authentication:Passkey:Enabled` | `true` | Offer passkey sign-in and enrollment |
| `Authentication:Passkey:RelyingPartyId` | null | Bare domain the passkey is bound to; null derives it from the request host |
| `Authentication:Passkey:RelyingPartyName` | `AuthHoc` | Name the authenticator shows when saving the passkey |
| `Authentication:Passkey:Origins` | `[]` | Accepted browser origins; empty derives from the request |
| `Authentication:Passkey:ChallengeLifetimeSeconds` | `300` | How long a ceremony challenge stays usable |
| `Authentication:Passkey:RequireUserVerification` | `false` | Demand a PIN or biometric, not just presence |
| `Authentication:Certificate:Headers:Certificate` | `X-SSL-Client-Cert` | Header carrying the full certificate (PEM, URL-encoded PEM, or base64 DER) |
| `Authentication:Certificate:Headers:Subject` | `X-SSL-Client-S-DN` | Header carrying the subject DN |
| `Authentication:Certificate:Headers:Verify` | `X-SSL-Client-Verify` | Header carrying the proxy's chain-validation result |
| `Authentication:Certificate:VerifySuccessValue` | `SUCCESS` | Verify-header value meaning "proxy validated the chain" |
| `Authentication:Certificate:TrustStore` | null | PEM bundle file or directory of `.pem`/`.crt` trust anchors. System roots are not used |
| `Authentication:Certificate:TrustSubjectAssertion` | `false` | Accept Subject + Verify headers without a full certificate. Keep off unless the proxy validates chains and is the only route in |
| `Authentication:Certificate:AutoRegister` | `false` | Unknown valid certificate → Active user. Off → `PendingReview`, approve via Admin API |
| `Authentication:Certificate:AutoRegisterEmailDomains` | `[]` | With `AutoRegister` off: a valid certificate whose attested email domain is listed → Active user; others queue |
| `Authentication:Registration:Enabled` | `true` | Accept self-registration at `/Register` |
| `Authentication:Registration:RequireInvitation` | `false` | Refuse sign-ups that carry no invitation |
| `Authentication:Invitation:AutoRegister` | `true` | Valid invitation → Active user. Off → `PendingReview`, same meaning as the certificate switch above |
| `Authentication:Lockout:MaxFailedAttempts` | `5` | Consecutive failed password/TOTP attempts that lock the account; only a completed sign-in resets the count. `0` disables |
| `Authentication:Lockout:DurationMinutes` | `15` | How long a lockout lasts. A locked account answers exactly like a wrong password |
| `Authentication:RateLimit:Enabled` | `true` | Per-client-IP limit on login, TOTP and device-code posts (HTTP 429). Behind a proxy, needs `Proxy:UseForwardedHeaders` or all users share one budget |
| `Authentication:RateLimit:PermitLimit` | `20` | Posts allowed per IP, per page, per window |
| `Authentication:RateLimit:WindowSeconds` | `60` | Length of the fixed window |
| `Proxy:UseForwardedHeaders` | `false` | Honor `X-Forwarded-For/Proto/Host` from trusted proxies |
| `Proxy:KnownNetworks` | `[]` | CIDRs allowed to set forwarded headers. With both lists empty: RFC 1918 + loopback. Setting either list replaces that default |
| `Proxy:KnownProxies` | `[]` | IPs allowed to set forwarded headers |
| `Admin:Scope` | `authhoc.admin` | Bearer scope granting cross-client Claims API access and the Admin API |
| `Kestrel:Certificates:Default:Path` / `Password` | — | Server certificate when TLS terminates at Kestrel (`.pfx`, or `.pem` + `KeyPath`) |
| `Kestrel:Endpoints:Https:Url` | — | e.g. `https://0.0.0.0:8443` |
| `ASPNETCORE_HTTP_PORTS` / `ASPNETCORE_URLS` | `8080` in the image | Listen port / addresses (env vars from the base image) |

---

## 3. Database connection strings

The scheme picks the EF Core provider; the rest is converted to the provider's native form.

| Form | Provider | Notes |
|---|---|---|
| `memory://authhoc` | InMemory | Data lost on restart. Dev, tests, throwaway demos |
| `postgres://user:pw@host:5432/db?sslmode=disable` | Npgsql | `postgresql://` also accepted. Query keys pass through (`sslmode=require`, `pooling=false`, …) |
| `sqlserver://user:pw@host:1433/db?TrustServerCertificate=true` | SQL Server | `mssql://` also accepted. Query keys pass through (`Encrypt=false`, …) |
| `Host=…;Database=…;Username=…` + `Database:Provider=PostgreSQL` | as named | Native string, verbatim. Use when the URL form cannot express what you need |

Percent-encode reserved characters in the password (`p@ss` → `p%40ss`; the SQL Server example above needs
`Str0ng%21Pass` for `Str0ng!Pass`). The schema is versioned with EF Core migrations and brought up to date at
startup, or by a separate job — see [section 4a](#4a-schema-and-migrations).

`Database:InitOnly=true` creates the schema, imports the seed and exits — useful as a Kubernetes init
container or a compose `depends_on: condition: service_completed_successfully` step.

---

## 4. Seeding

Seed data is imported at every start from `Seed:File` (JSON) and `Seed:Inline` (configuration, same
shape), merged. Import is an idempotent upsert keyed by `Id` (clients, resources) or `Username`
(users), so the file can stay in place across restarts. `src/AuthHoc/seed.example.json` is a complete
example; the shape is `SeedModel` in `src/AuthHoc/Data/Seeding/SeedModel.cs`:

```jsonc
{
  "Users": [
    {
      "Id": null,                        // optional; generated (guid) when omitted
      "Username": "alice",               // required, unique
      "Password": "plaintext or {hash}…",// optional (certificate-only users have none); hashed on import
      "Totp": "BASE32SECRET",            // optional; enables TOTP with this secret (protected at rest)
      "CertificateThumbprint": null,     // optional; sha1 hex, matched first in certificate sign-in
      "CertificateSubject": null,        // optional; subject DN, matched second
      "Status": "Active",                // Active | PendingReview | Disabled
      "Roles": "admin"                   // space-delimited; "admin" grants the Admin API via cookie
    }
  ],
  "Clients": [
    {
      "Id": "spa",                       // required = client_id
      "Name": "Sample SPA",
      "Enabled": true,
      "Secrets": [],                     // see "Client secrets" below; empty list = public client
      "RedirectUris": [ "http://localhost:3000/cb" ],
      "PostLogoutRedirectUris": [ "http://localhost:3000/" ],
      "FrontchannelLogoutUri": null,     // optional; iframe at sign-out — see §11a
      "BackchannelLogoutUri": null,      // optional; logout_token POST when a session ends — see §11a
      "AllowedGrants": "authorization_code refresh_token",   // + client_credentials,
                                             // urn:ietf:params:oauth:grant-type:device_code
      "AllowedScopes": "openid profile email offline_access api.read",
      "RequirePkce": true,               // S256 always required for public clients regardless
      "SkipConsent": false,
      "IdTokenScopes": "",               // scopes whose claims also go in the ID token — see §12
      "Durations": {                     // duration strings: 30s, 5m, 1h, 30d
        "Code": "5m", "AccessToken": "1h", "IdToken": "5m",
        "RefreshAbsolute": "30d", "RefreshSliding": "15d", "Consent": "30d"
      }
    }
  ],
  "Resources": [
    {
      "Id": "api",                       // becomes an `aud` value when any of its scopes is granted
      "Name": "Sample API",
      "Scopes": [
        { "Name": "api.read", "Description": "Read your data", "ClaimTypes": "role" }
      ]                                  // ClaimTypes: space-delimited claim types released with the scope
    }
  ],
  "Claims": [
    { "Username": "alice", "Type": "email", "Value": "alice@example.test" },                    // ClientId omitted = __authhoc__ (user-owned)
    { "Username": "alice", "ClientId": "svc-client", "Type": "role", "Value": "reader" }        // client-specific
  ]
}
```

Hashing rules:

- `Users[].Password` is hashed with ASP.NET Core `PasswordHasher` on import.
- `Users[].Password` that starts with `{hash}` is stored as-is (minus the prefix): `"{hash}<PasswordHasher output>"`.
- Client secrets: see below.

### Client secrets

Only a SHA-256 of a client secret is ever stored. Each entry in `Secrets` names one source:

```jsonc
"Secrets": [
  "plaintext-of-at-least-32-characters…",                    // plaintext
  "{hash}9f86d081884c7d65…",                                  // SHA-256 hex, short form
  { "Hash": "9f86d081884c7d65…" },                            // SHA-256 hex
  { "FromFile": "/run/secrets/orders-api" },                  // a mounted Docker / Kubernetes secret
  { "FromEnv": "ORDERS_API_CLIENT_SECRET" },                  // an environment variable
  { "Hash": "…", "Description": "2026-07", "ExpiresAt": "2026-10-20T00:00:00Z" }  // any form + metadata
]
```

The same forms work from configuration: `Seed__Inline__Clients__0__Secrets__0=<plaintext>` or
`Seed__Inline__Clients__0__Secrets__0__FromFile=/run/secrets/orders-api`. A relative `FromFile` is taken
from the content root, like `Seed:File`. Anything wrong — a missing file or variable, a malformed hash,
two sources in one entry — stops startup with a message naming the client.

- **Plaintext must be at least 32 characters.** The stored hash is unsalted, which only holds up for random
  secrets; generate one with `openssl rand -base64 32`. Hashes can't be checked, so seeding a `Hash` is
  taken to mean a generated secret.
- **Hashes may be either case.** They are lowered on import — PowerShell's `Get-FileHash` prints upper case.
  Compute one with `printf %s "$SECRET" | sha256sum`.

**Deploying AuthHoc and its clients together.** Give the client the plaintext and AuthHoc only the hash:

1. The pipeline generates a secret once (`openssl rand -base64 32`) and keeps it in the secret store.
2. The client app is deployed with the plaintext.
3. AuthHoc's seed holds `{ "Hash": "<sha256 of it>" }`.

AuthHoc's configuration then holds nothing that can authenticate as the client, so its seed can live in git
with the rest of the deployment; only the client's deployment reads the secret store. To keep the plaintext
out of the pipeline entirely, mount it for AuthHoc too and use `FromFile`.

**Rotating without downtime.** Seed the new secret alongside the old one — the list allows several — with
an `ExpiresAt` on the old. Deploy the clients with the new secret; remove the old entry once they're all on it.

**The seed owns the clients and resources it declares.** Every start re-applies the seed's definition, so the
Admin API refuses to change one (409, with `"seedManaged": true` on the client or resource) rather than
accept an edit the next restart would undo. Change it in the seed and redeploy. One the seed stops declaring
is handed over to the Admin API on the next start.

**Several replicas: seed once.** Nothing stops replicas seeding at the same moment. Run the seed as a
one-off — `Database__InitOnly=true` as a pipeline step or init container, with the full seed — and start
the serving replicas without one. Serving replicas without a seed leave ownership exactly as the last
seed run set it.

Inline seeding from environment variables works for small setups:

```bash
Seed__Inline__Users__0__Username=admin
Seed__Inline__Users__0__Password=change-me-please
Seed__Inline__Users__0__Roles=admin
```

---

## 4a. Schema and migrations

The schema is versioned with EF Core migrations. Because EF generates provider-specific SQL, there are two
sets — `Data/Migrations/PostgreSQL` and `Data/Migrations/SqlServer` — each owned by a subclass of the runtime
context so both can live in one assembly without colliding. The right set is chosen from the connection
string's scheme; the in-memory provider has no migrations and is simply created.

A normal start applies anything outstanding and then seeds, so a single container needs no extra step.

### Migrating as a separate job

`Database:MigrateOnly=true` applies migrations and exits. It does **not** build the application: no port is
bound, no signing key is minted, no Data Protection ring is written, and nothing is seeded. That matters
because those things would be encrypted with a key this job has no reason to hold.

So the job needs only a connection string — one that may differ from the runtime's, which is the usual shape:
DDL rights here, least privilege there.

```bash
Database__ConnectionString='postgres://migrator:pw@db/authhoc' Database__MigrateOnly=true \
  dotnet AuthHoc.dll
```

The exit code is what an orchestrator reads: **0** applied or already current, **1** failed. A failure means
the app should not start, so an init container failing the pod is the correct outcome.

```yaml
initContainers:
  - name: migrate
    image: authhoc:latest
    env:
      - name: Database__MigrateOnly
        value: "true"
      - name: Database__ConnectionString          # DDL-privileged
        valueFrom: { secretKeyRef: { name: authhoc-migrate, key: connection } }
containers:
  - name: authhoc
    image: authhoc:latest
    env:
      - name: Database__ConnectionString          # least privilege, no DDL
        valueFrom: { secretKeyRef: { name: authhoc, key: connection } }
      - name: DataAtRest__EncryptionKey
        valueFrom: { secretKeyRef: { name: authhoc, key: data-key } }
```

Running it repeatedly is safe: a database already at the latest migration reports "nothing to apply" and
exits 0. `Database:InitOnly` is the same idea but also seeds, for when one job should do both.

### Usernames

A user has both the name as typed and a `NormalizedUsername` — invariant upper case — and the unique index
sits on the normalized form. So `alice` and `Alice` cannot both exist, either spelling signs the same account
in, and the admin API finds a user by any casing. The fold is invariant on purpose: a culture-sensitive one
would read `IAIN` and `iain` as different accounts on a Turkish host.

The database enforces it, not a check before the insert, so two concurrent registrations racing for the same
name cannot both win.

### Adding a migration

Change the model, then generate for **both** providers or they drift:

```bash
dotnet ef migrations add <Name> --project src/AuthHoc \
  --context PostgresAuthHocDbContext  --output-dir Data/Migrations/PostgreSQL
dotnet ef migrations add <Name> --project src/AuthHoc \
  --context SqlServerAuthHocDbContext --output-dir Data/Migrations/SqlServer
```

`dotnet ef` is pinned in `.config/dotnet-tools.json`; run `dotnet tool restore` first. A design-time factory
supplies a dummy connection string, so no database is needed to generate or script a migration:

```bash
dotnet ef migrations script --project src/AuthHoc --context PostgresAuthHocDbContext --idempotent
```

### A note on globalization

`InvariantGlobalization` must stay off: `Microsoft.Data.SqlClient` refuses to open a connection in invariant
mode. The Debian-based runtime image ships ICU, so nothing extra is needed; an Alpine base would need
`icu-libs`.

---

## 5. Signing keys and rotation

- With no `Oidc:SigningKeyFile`, the first start generates an RSA-2048 key (`RS256`) and stores it in
  the `SigningKeys` table with the private key wrapped by ASP.NET Core Data Protection (section 6).
- A background service checks hourly and at startup. When the newest key is older than
  `KeyLifetimeDays / 2`, a new key is generated and becomes the signing key immediately.
- A key past its full lifetime is marked retired but stays in `/.well-known/jwks` for one further
  lifetime so tokens signed with it still validate; then it disappears. So JWKS normally lists one or
  two keys; with the defaults a key signs for 45 days and is publishable for 180.
- Relying relying parties should re-fetch JWKS when they meet an unknown `kid` (all mainstream libraries do).
- `Oidc:SigningKeyFile=/etc/authhoc/signing.pem` (PKCS#8 or PKCS#1 RSA private key) makes that the
  only key; no rotation. Rotate by replacing the file and restarting — the previous key is *not* kept,
  so plan a short overlap window or accept that in-flight tokens fail validation.
- To watch rotation quickly: `Oidc__KeyLifetimeDays=0.01` (≈14 min) and poll `/.well-known/jwks`.

---

## 6. The data-at-rest key (the one secret to keep)

Almost everything AuthHoc stores is hashed — passwords, client secrets, invitation tokens, authorization
codes, refresh tokens — and a hash cannot be turned back into what it came from, so a stolen database gives
nothing away. Two things cannot work that way:

| | Why it must be reversible | If it is lost |
|---|---|---|
| **TOTP secrets** | The server recomputes `HMAC(secret, time)` to check six digits, so it needs the secret itself | **Unrecoverable.** Every user re-enrolls |
| **OIDC signing keys** | The server signs tokens with the private key | Recoverable: a fresh key is minted, tokens in flight fail |

`DataAtRest:EncryptionKey` is what wraps those, plus Data Protection's own key ring. It is the only secret a
deployment has to carry — everything else is generated and rotated by the app.

```bash
openssl rand -base64 32
DataAtRest__EncryptionKey='the-base64-string'
```

32 bytes of base64, nothing else accepted. Start without it against a real database and the app refuses to
start, with that command in the error.

An in-memory database is exempt, since it discards everything on restart anyway: a key is generated for the
process and a warning logged. It is a real key doing real work — encryption, the startup migration pass and
all — so a development run exercises the same path a production one does. Only its lifetime differs.

### What this buys you

Data Protection keys go **in the database**, encrypted with your key (AES-256-GCM). So:

- **no volume to mount.** Both compose files used to need one; they no longer do.
- **replicas just work.** They share the ring through the database, with no shared filesystem.
- **a database dump stays inert.** The key that opens it is not in the dump.

Data Protection keeps rotating its own keys on its 90-day schedule, unattended. Those keys are now
disposable: they protect session cookies, antiforgery tokens and the passkey/TOTP sign-in challenges, so
losing them costs a signed-out session and a retry. Nothing irreplaceable rides on them any more.

### Rotating the key

The data-at-rest key is the "forever" key, so rotation is deliberate rather than automatic. Move the old
value to `PreviousEncryptionKeys`, set the new one, restart:

```bash
DataAtRest__EncryptionKey='new-base64'
DataAtRest__PreviousEncryptionKeys__0='old-base64'
```

At startup every TOTP secret and signing key still under an old key is re-wrapped under the new one, and
the log says how many. Once a run reports nothing left to migrate, drop the previous key. Values carry the
id of the key that wrote them, so the pass knows exactly what is left and re-running is harmless.

Rotate **without** keeping the old key and TOTP enrollments become unreadable — the log names each affected
user — while signing keys are simply retired and regenerated. Put the old key back and the next restart
finishes the job; nothing is destroyed in the meantime.

### Keeping the keys on disk instead

`DataAtRest:KeysOnFileSystem=true` puts the Data Protection ring back in the user profile
(`/home/app/.aspnet/DataProtection-Keys` in the container, `~/.aspnet/DataProtection-Keys` under
`dotnet run`), still encrypted with your key. Mount a volume there if you use it; a bind mount must be
writable by uid 1654. Replicas then need to share that directory. The database is the default because it
needs none of this.

---

## 7. Reverse proxies, forwarded headers, PathBase

Behind any TLS-terminating proxy, set:

```bash
Proxy__UseForwardedHeaders=true
# Optional: forwarded headers are trusted from RFC 1918 networks and loopback by default. Narrow it with
# Proxy__KnownProxies__0=<proxy ip> or Proxy__KnownNetworks__0=<cidr>; either replaces the default.
```

Every host the proxy routes here becomes its own issuer (`https://<host>{PathBase}`), so route only the
intended domains — Traefik `Host()` rules do; with nginx, add a `default_server` that rejects unknown hosts.
Keep the app's port unpublished: anything on a trusted network that reaches it directly can forge `X-Forwarded-*`.

and have the proxy send `X-Forwarded-Proto`, `X-Forwarded-Host` and `X-Forwarded-For` (see
[`nginx-cert-headers.conf`](nginx-cert-headers.conf); Traefik sends them by default). Without this the
derived issuer would be `http://authhoc:8080`, redirects would go to the wrong host and the Secure
cookie would never be set. Alternatively pin `Oidc__Issuer=https://auth.example.test` — the discovery
document then always advertises that, whatever the request looked like.

Hosting under a sub-path: `PathBase=/auth` and proxy `/auth/` to the app *without* stripping the
prefix (`proxy_pass http://authhoc;` in nginx, no `StripPrefix` in Traefik). Everything, including
`/.well-known/*`, then lives under `/auth`.

The container listens on plain HTTP (`ASPNETCORE_URLS=http://+:8080`). `Oidc:RequireHttps` stays true
in production; it is satisfied by the forwarded `https` scheme.

---

## 8. Certificate modes

Password and password+TOTP sign-in always work. `Authentication:Certificate:Mode` adds client
certificates:

### `None` (default)

No certificate handling.

### `Kestrel` — TLS terminates at the app

Kestrel asks for (but does not require) a client certificate on every connection. Configure the server
certificate and a trust store:

```bash
Kestrel__Endpoints__Https__Url=https://0.0.0.0:8443
Kestrel__Certificates__Default__Path=/etc/authhoc/server.pfx
Kestrel__Certificates__Default__Password=…
Authentication__Certificate__Mode=Kestrel
Authentication__Certificate__TrustStore=/etc/authhoc/ca.pem
```

Client certificates are optional (`ClientCertificateMode.AllowCertificate`), so browsers without one
still reach the login page. Presented certificates are chain-validated against `TrustStore` only.

### `Header` — TLS terminates at nginx/Traefik

The proxy terminates TLS, optionally verifies the client certificate, and forwards it in headers.
AuthHoc reads, in order:

1. `Headers:Certificate` present → parse (PEM, URL-encoded PEM as nginx sends, or base64 DER) →
   chain-validate against `TrustStore` → identity from the certificate.
2. Otherwise, if `TrustSubjectAssertion=true` **and** `Headers:Verify == VerifySuccessValue` **and**
   `Headers:Subject` present → identity from the subject DN alone.
3. Otherwise no certificate identity; normal login.

The resulting identity is matched to a user by `CertificateThumbprint`, then `CertificateSubject`. No
match: `AutoRegister=true` creates an Active user (username from CN, else full DN); `false` creates a
`PendingReview` user, shows `/Login/Pending`, and an admin approves via `POST /api/admin/review/{id}/approve`.

**Admitting by email domain.** `AutoRegister` is all or nothing. To admit only your own people automatically,
leave it off and list their domains:

```bash
Authentication__Certificate__AutoRegisterEmailDomains__0=example.com
Authentication__Certificate__AutoRegisterEmailDomains__1=example.org
```

A valid certificate whose email is in a listed domain creates an Active user; any other valid certificate
still creates a `PendingReview` user, as before. The email is the one the issuing CA attested — the first
`rfc822Name` in the subject alternative name, else the subject's `emailAddress` — so it is exactly as
trustworthy as your trust store. Domains match exactly, ignoring case: `example.com` does not admit
`mail.example.com`; list both to allow both.

This applies to certificates only. Self-registration (§10) collects no email, and nothing verifies an address
a user types, so a domain rule there would let anyone admit themselves by claiming an address.

> **Security.** In `Header` mode the app believes whatever arrives in those headers. It must be reachable
> **only** through the proxy: bind Kestrel to `127.0.0.1`, or keep the container on an internal docker
> network without a published port. The proxy must *set* (overwrite) the headers on every request so a
> client cannot inject them. Leave `TrustSubjectAssertion=false` unless the full certificate genuinely
> cannot be forwarded — with it on, anyone who can reach the app directly can become any subject by
> sending two headers.

**nginx** — full snippet in [`nginx-cert-headers.conf`](nginx-cert-headers.conf); the essential lines:

```nginx
ssl_verify_client        optional;
ssl_client_certificate   /etc/nginx/ca.pem;
proxy_set_header X-SSL-Client-Cert    $ssl_client_escaped_cert;
proxy_set_header X-SSL-Client-S-DN    $ssl_client_s_dn;
proxy_set_header X-SSL-Client-Verify  $ssl_client_verify;
proxy_set_header X-Forwarded-Proto    $scheme;
proxy_set_header X-Forwarded-Host     $host;
proxy_set_header X-Forwarded-For      $proxy_add_x_forwarded_for;
```

App side: `Authentication__Certificate__Mode=Header`, `Authentication__Certificate__TrustStore=/etc/authhoc/ca.pem`,
`Proxy__UseForwardedHeaders=true`, `Proxy__KnownProxies__0=<nginx ip>`. The default header names match nginx.

**Traefik** — full dynamic config in [`traefik-example.yml`](traefik-example.yml). Traefik's
`passTLSClientCert` middleware (`pem: true`, `info.subject…`) forwards the certificate as
`X-Forwarded-Tls-Client-Cert` (URL-encoded PEM) and emits no verify header, so:

```bash
Authentication__Certificate__Mode=Header
Authentication__Certificate__Headers__Certificate=X-Forwarded-Tls-Client-Cert
Authentication__Certificate__TrustStore=/etc/authhoc/ca.pem
Proxy__UseForwardedHeaders=true
Proxy__KnownProxies__0=<traefik ip>
```

`TrustSubjectAssertion` cannot be used with Traefik; the full certificate is always required.

Testing without a proxy (Development only):

```bash
Authentication__Certificate__Mode=Header Authentication__Certificate__TrustStore=deploy/test-ca.pem dotnet run --project src/AuthHoc
curl -s -H "X-SSL-Client-Cert: $(sed 's/ /%20/g;s/$/%0A/' client.pem | tr -d '\n')" \
     localhost:5000/Account -o /dev/null -w '%{http_code}\n'      # 200 auto-register / 302 → /Login/Pending
```

---

## 9. Passkeys

WebAuthn, passwordless. A user adds a passkey at `/Account/Passkeys` while signed in, then signs in from the
button on `/Login` — no username typed, because the credential is discoverable and names its own account.

Nothing needs configuring on a single host: the relying party id and the accepted origin are both derived
from the request.

### What is and is not implemented

- **Algorithms:** ES256 (what essentially every passkey provider uses) and RS256. Anything else is refused at
  registration rather than stored as a credential that could never be verified.
- **Discoverable credentials only** (`residentKey: required`), which is what makes usernameless sign-in work.
- **Attestation is requested as `none` and never verified.** Attestation answers "which model of authenticator
  is this", and this server has no policy about that; passkey providers send `none` regardless. What binds a
  passkey to an account is that the user was already signed in when they registered it. If you need to restrict
  enrollment to specific hardware, this is the piece you would have to add.
- **Checked on every assertion:** challenge (issued by us, single use, short-lived), origin, relying party id
  hash, user presence, user verification when required, the signature itself, the user handle against the
  stored credential, and the signature counter.

### Signature counters

Most passkey providers never implement one and report `0` forever, which the spec allows. A counter that has
been non-zero and then fails to advance is treated as a possible cloned authenticator and the assertion is
refused.

### Relying party id and origins

The RP id is a bare domain — no scheme, no port. The browser requires the page origin to be that domain or a
subdomain of it.

```bash
# One host, nothing to configure:
#   https://auth.example.test  -> RP id auth.example.test, origin https://auth.example.test

# Share passkeys across subdomains:
Authentication__Passkey__RelyingPartyId=example.test

# Behind a proxy that rewrites the origin the browser sees:
Authentication__Passkey__Origins__0=https://auth.example.test
```

`Proxy:UseForwardedHeaders` matters here: without it the app derives the RP id from the internal host and every
ceremony fails the origin check. **Changing the RP id invalidates every passkey already registered** — they are
bound to the domain they were created for.

Passkeys need a secure context. Browsers treat `http://localhost` as secure, so local development works, but
any other host must be HTTPS.

An **IP address cannot be a relying party id** — the spec requires a registrable domain, so browsers refuse
`https://192.0.2.10` outright. Reaching a dev instance on `http://127.0.0.1:5000` has the same problem: use
`http://localhost:5000` instead, or give the host a real name. Everything else in AuthHoc works fine over an
IP; passkeys are the exception.

### Accounts with no password

A user can have a passkey and no password at all. They create one at `/Register/Passkey` (linked from
`/Register` when the browser supports passkeys): username, optional invitation, then the browser's passkey
prompt. Invitations and the review queue work exactly as for password registration (section 10). The account,
its passkey and the invitation use are saved together once the passkey verifies, so an abandoned or failed
attempt leaves nothing behind.

`/Account/Passkeys` refuses to remove the last passkey of a user who has no password, so nobody locks themselves
out through the UI.

### Setup links

An administrator can send anyone with an account a link that registers a passkey for it, no sign-in needed:
the way into an account created through the Admin API without a password, and the way back in for someone who
has lost every passkey.

```bash
curl -s -X POST -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
     -d '{"expiresAt":"2026-12-24T17:00:00Z"}' $BASE/api/admin/users/jo/setup-link
```
```json
{ "url": "https://auth.example.test/Setup?token=Qm9i…", "token": "Qm9i…", "expiresAt": "2026-12-24T17:00:00+00:00" }
```

- The link is good once, and for 24 hours when `expiresAt` is omitted (30 days at most). Only its hash is
  stored, so a lost link has to be reissued. Issuing a new one withdraws the old;
  `DELETE /api/admin/users/{id}/setup-link` withdraws it outright.
- Opening it spends nothing, so mail scanners and link previews are harmless. It is spent only in the save that
  stores the passkey; a cancelled or failed prompt leaves it usable.
- An active account is signed in straight away, with the same `amr` as a passkey sign-in. An account still in
  review gets its passkey but no session until it is approved. Disabled accounts get no link, and a link stops
  working if its account is disabled.
- The link *is* the credential until it is used: whoever opens it first gets a passkey on the account. Send it
  over a channel only its owner reads, and keep the expiry short.
- The URL is built from `Oidc:Issuer`, or from the host the Admin API request arrived on. Passkeys are bound to
  that host (or `Authentication:Passkey:RelyingPartyId`), so call the API on the host people sign in at.
- Spent and expired links are deleted by the hourly cleanup a week after they stop working.

### What sign-in records

`amr` follows RFC 8176: `swk` (possession of the key) and `user` (presence test) always, plus `mfa` when the
authenticator verified the user with a PIN or biometric. Relying parties see these in the ID token.

---

## 9a. Requiring two-factor sign-in

`Authentication:RequireTotp=true` makes every session two-factor:

- **Password sign-in** needs an authenticator code. A user who has none is taken to `/Login/TotpSetup` after
  the password step and enrolls there — scan the QR code, enter the first code — before getting a session.
- **Passkeys** count when the authenticator verified the user (PIN or biometric); that is already two factors.
  The setting also turns on `Authentication:Passkey:RequireUserVerification`, so presence-only passkeys are refused.
- **Client certificates** are unaffected; whether a certificate is enough is the certificate configuration's call (§8).
- **It takes effect at once.** A single-factor session from before the switch is rejected at its next request.
- **Users can't turn TOTP off** while it's required. An administrator can still reset it for a lost phone
  (`PATCH /api/admin/users/{id}` with `"clearTotp": true`); the user enrolls again at their next sign-in.

Enrollment at sign-in trusts whoever knows the password at that moment, as any first-time enrollment must. Turn
this on before handing out accounts, or reset the password of any account whose password may be known to others.

## 10. Registration and invitations

There is no email or SMS verification, so an account gets in one of two ways: it **registers and waits** for an
admin to approve it, or it **arrives pre-approved** with an invitation an admin issued.

```
/Register  ──no invitation──▶  PendingReview  ──▶  GET /api/admin/review  ──▶  approve
           ──valid invitation─▶  Active  ──▶  signed in immediately
```

`Authentication:Invitation:AutoRegister` is what makes the second path skip the queue, and it means exactly
what `Authentication:Certificate:AutoRegister` means for a valid client certificate: **on** creates an Active
account, **off** creates a `PendingReview` one. Turn it off and an invitation still has to be valid to register,
it just no longer counts as approval.

### Issuing an invitation

```bash
curl -s -X POST -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
     -d '{"uses":1,"expiresAt":"2026-12-31T00:00:00Z","label":"for Bob"}' \
     $BASE/api/admin/invitations
```
```json
{ "invitation": { "id": "3f2a…", "label": "for Bob", "usesTotal": 1, "usesRemaining": 1,
                  "usesSpent": 0, "expiresAt": "2026-12-31T00:00:00+00:00", "status": "Active" },
  "token": "8Kd2…" }
```

`uses` defaults to 1 — a single-use invitation. Set it higher for a token that covers a whole team; each
registration decrements it. `expiresAt` may be omitted for a token that never expires. **The token is returned
once**; only its sha256 is stored, so a lost token has to be reissued.

Hand it over as a code to paste, or as a link that prefills the field:

```
https://auth.example.test/Register?invite=8Kd2…
```

### Managing them

| | |
|---|---|
| `GET /api/admin/invitations?status=` | List; filter by `Active`, `Expired`, `Exhausted` or `Revoked`. Never returns tokens |
| `GET /api/admin/invitations/{id}` | One, with `usesRemaining` and `usesSpent` |
| `POST /api/admin/invitations/{id}/revoke` | Stop it immediately; 409 if already revoked |
| `DELETE /api/admin/invitations/{id}` | Remove it outright |

A registered account keeps the `invitationId` it used, so you can see which invitation let someone in.

### Notes

- A use is taken in the same transaction that creates the account, so a registration that fails — a taken
  username, say — costs nothing. On PostgreSQL and SQL Server `UsesRemaining` is a concurrency token, so two
  people racing for the last use cannot both win.
- A wrong or expired code is an error on the form, not a silent fall-back to the queue: someone who was given a
  code should find out it did not work rather than quietly joining a queue nobody is watching.
- Registration sets either a password (`/Register`) or a passkey (`/Register/Passkey`, section 9). Either kind of
  account can add passkeys later at `/Account/Passkeys`.
- `Registration:Enabled=false` hides `/Register` entirely and removes the link from the sign-in page.

---

## 10a. The admin pages

Users with the `admin` role get an **Admin** link in the header, leading to `/Admin`:

| Page | Shows |
|---|---|
| Overview | Counts for each area, and how many accounts are awaiting review |
| Users | Every account, searchable by name and filterable by status, with how each signs in; a form to create one |
| User | One account (`/Admin/User/{id}`): status and roles, password reset, TOTP removal, passkeys, client-certificate binding, setup link, delete |
| Clients | Every client: grants, scopes, ID-token scopes, live secrets, redirect URIs; badges for public, seed-managed, skips consent |
| Client | Create one (`/Admin/Client`) or edit one (`/Admin/Client/{id}`): every setting, its secrets (generated, shown once), delete |
| Resources | Each resource (token audience) and the claims each of its scopes releases |
| Resource | Create one (`/Admin/Resource`) or edit one (`/Admin/Resource/{id}`): its name and scopes, delete |
| Grants | Live grants — codes, refresh tokens, consents, device requests not yet spent, revoked or expired; newest 200 |
| Sessions | Who is signed in: methods used, when they signed in, last seen, IP and browser; your own marked "you" |
| Invitations | Every invitation and its state, and a form to generate one — the link and code are shown once |

**Users.** Creating an account without a password can issue its passkey setup link in the same step; the link
is shown once, on that response, like an invitation (see [Setup links](#setup-links)). An account's own page
issues, replaces or withdraws its link, and removes passkeys — a lost device. Accounts awaiting review are the
`PendingReview` filter on Users: set one Active to approve it, Disabled to reject it. Changes go through the same
rules as `/api/admin/users`. An admin cannot disable, demote or delete their own account from these pages.

**Clients and resources.** The editors apply the same rules as `/api/admin/clients` and `/api/admin/resources`
— the same validation, the same full replace on save. One declared in the seed opens read-only, saying so: the
next start would undo an edit (§4).

Two actions on the other pages:

- **Revoke** a grant. A refresh token takes its whole rotation chain with it — and so every access token issued
  from that chain, which the bearer handler then refuses. A code, consent or device request is revoked alone.
- **End** a session. Its cookie is refused from the next request, and the grants issued during it are revoked
  too, so the user can't carry on through an app on a refresh token. Ending your own session signs you out.

These and every change to users, clients and resources are logged with the acting admin's id. Anyone else
signed in gets an access-denied page; anyone not signed in is sent to sign in.

**Users see their own grants too**, at `/Account/Apps`: each application holding remembered consent or a live
refresh token, what it was allowed, and a **Revoke** button. Revoking ends all of them for that application —
its refresh chains, so the access tokens issued from them are refused, and its consent, so it asks again.

**Sessions are recorded.** A session is still just the signed cookie, but each sign-in now also writes a row
— whichever way the user signed in — that sign-out marks ended. Last-seen is updated at most every five
minutes rather than on every request. A cookie whose session was ended is refused even if it survives
somewhere. Rows are deleted seven days after they stop mattering: ended, or idle past the cookie lifetime.

**Expired grants are pruned too**, by the same hourly job. A grant is kept for seven days plus the longest
access-token lifetime any client has, past its own expiry, because grants are where revocation is recorded:
an access token names its chain's root grant, and is refused once that root is revoked. A root also stays as
long as any grant in its chain does. Superseded or revoked consents go seven days after they were replaced.

## 11. Device flow

For input-constrained clients — a TV app, a CLI, anything without a browser. RFC 8628. The device gets two
codes: one it polls with, one the person types on a phone or laptop.

Give the client the grant (and no redirect URIs — it never receives one):

```json
{ "Id": "tv", "Name": "Living-room app",
  "AllowedGrants": "urn:ietf:params:oauth:grant-type:device_code refresh_token",
  "AllowedScopes": "openid profile email offline_access api.read" }
```

**1. The device asks for codes.** Client authentication is the same as at the token endpoint, so a public
client sends only `client_id`. Omitting `scope` requests everything the client is allowed.

```bash
curl -s -d client_id=tv -d 'scope=openid offline_access api.read' \
     localhost:5000/oidc/device_authorization
```
```json
{ "device_code": "n0tAr3alC0de…", "user_code": "BCDF-GHJK",
  "verification_uri": "http://localhost:5000/Device",
  "verification_uri_complete": "http://localhost:5000/Device?user_code=BCDF-GHJK",
  "expires_in": 600, "interval": 5 }
```

The device shows `user_code` and `verification_uri` (or a QR of `verification_uri_complete`).

**2. The person approves.** They open the URL, sign in if they are not already, check the code matches what
the device shows, and see which client is asking and for what before choosing Allow or Deny.

**3. The device polls** the token endpoint every `interval` seconds:

```bash
curl -s -d grant_type=urn:ietf:params:oauth:grant-type:device_code \
     -d client_id=tv -d device_code=n0tAr3alC0de… localhost:5000/oidc/token
```

| Answer | Meaning |
|---|---|
| `authorization_pending` | Nobody has answered yet — keep polling at `interval` |
| `slow_down` | Polled faster than `interval`; per RFC 8628 add 5s and carry on |
| `access_denied` | The user chose Deny — stop |
| `expired_token` | `expires_in` elapsed — start again for fresh codes |
| tokens | Approved; the device code is consumed and cannot be replayed |

Tokens come back exactly as in any other grant, including `id_token` when `openid` was granted and a
refresh token when `offline_access` was and the client allows `refresh_token`.

### Notes

- Only hashes of both codes are stored; the plaintext exists in the one response above.
- User codes are 8 characters from a 20-character alphabet with no vowels and no look-alikes (`I/1`,
  `O/0`, `U/V`) — readable off a screen, and ~2.6e10 combinations against a 10-minute window.
- The verification page requires a signed-in user, so codes cannot be probed anonymously; a code that is
  unknown, already answered, or expired is refused without saying which.
- Approval is bound to the account that approved it and re-checked when tokens are minted: suspend the
  user between approval and the device's next poll and the poll fails rather than issuing.

---

## 11a. Client logout: front-channel and back-channel

RP-initiated logout (`{Oidc:Path}/endsession`) ends the AuthHoc session; these two tell the *other* applications
the user signed in to that it ended, so they can end theirs. Each client opts in by registering a URI — in the
seed, the Admin API or the admin pages:

```json
{ "Id": "orders-web",
  "FrontchannelLogoutUri": "https://orders.example.com/signout-oidc",
  "BackchannelLogoutUri": "https://orders.example.com/bc-logout" }
```

Discovery advertises `frontchannel_logout_supported`, `backchannel_logout_supported` and both
`…_session_supported` flags. ID tokens carry `sid`, which is how a client ties the notice to its own session.

**Who is told.** The clients that took part in the session: every client issued anything during it (each grant
records its session), that is enabled and registered the URI. A client the user never used in that session is
not told.

**Front-channel** (OIDC Front-Channel Logout 1.0) happens in the browser, so only on browser sign-outs — the
`/Logout` page and `endsession`. On the way out the browser passes through a short page that loads each client's
URI in a hidden iframe with `iss` and `sid` added to the query, then continues — to the post-logout redirect,
or the start page — once they have loaded, or after three seconds regardless. Without script, a meta refresh
does the same. The client's page must allow being framed by AuthHoc and clear its session cookie; third-party
cookie blocking in some browsers can stop that, which is what back-channel is for.

**Back-channel** (OIDC Back-Channel Logout 1.0) happens server to server, so it covers every way a session ends:
sign-out, `endsession`, an administrator ending it on the Sessions page, and the account being disabled
(noticed on its next request). Deleting an account deletes its grants, so nobody is left to tell. AuthHoc POSTs `logout_token=<jwt>` as a form to the URI:

| Logout token | |
|---|---|
| header `typ` | `logout+jwt` |
| `iss` | the issuer the session was signed in under |
| `aud` | the client id |
| `sub`, `sid` | the user and the session — both always present |
| `events` | `{"http://schemas.openid.net/event/backchannel-logout": {}}` |
| `iat`, `exp`, `jti` | two-minute lifetime; never a `nonce` |

It is signed with the same key as ID tokens, so a client validates it against the JWKS it already uses. Delivery
is in the background and never delays a sign-out: a 2xx answer is success, anything else is tried once more two
seconds later, then logged. Notices are held in memory, not in the database — a restart drops any still queued.

---

## 12. Claims API

Every user has a set of claims per client. The user's own claims live under the pseudo-client
`__authhoc__` (editable at `/Account/Claims` or `/api/me/claims`). A relying party stores its own
claims about a user under its `client_id`. When a token or `userinfo` response is built for a client,
the two are **composed**: start from the user's `__authhoc__` claims; a client claim with the same
`type` replaces *all* user values of that type; new types are added. Only the claim types released by
the granted scopes (resource `ClaimTypes`, plus the standard `profile` and `email` claims) appear in tokens.

### ID token or userinfo

By default, the **ID token carries identity and session claims only** — `sub`, `auth_time`, `sid`, `nonce`,
`amr`, `acr` — and scope claims such as `name` and `email` come from **`userinfo`** (and the access token).
That is what OIDC Core §5.4 specifies when an access token is issued, which AuthHoc always does.

> **Changed behavior:** ID tokens used to include `profile` and `email` claims. A client that reads `name` or
> `email` from the ID token must now either call `userinfo` or set `IdTokenScopes`.

Two ways to put more in the ID token:

- **`IdTokenScopes`** (per client, space-delimited): claims released by these scopes also go in the ID token,
  when the scope was granted. `"profile email"` restores the old behavior; a resource scope works too, e.g.
  `"api.read"` puts `role` there.
- **The `claims` request parameter** (OIDC Core §5.5): the client names individual claims for `id_token` and/or
  `userinfo`. It can only reach claims that the client's `AllowedScopes` could release — a request can narrow
  what the admin configured, never widen it. `essential` and `value` are accepted but don't filter or fail.

`profile` releases all fourteen standard claims (`name`, `family_name`, `given_name`, `middle_name`, `nickname`,
`preferred_username`, `profile`, `picture`, `website`, `gender`, `birthdate`, `zoneinfo`, `locale`,
`updated_at`). Values are written with their spec types: `email_verified`/`phone_number_verified` as booleans,
`updated_at` as epoch seconds (a stored date is converted), and standard claims always single-valued.

`acr` is derived from `amr`: `urn:authhoc:acr:multi-factor` for two factors (password plus authenticator code)
or a passkey that verified a PIN or biometric, otherwise `urn:authhoc:acr:single-factor`. `acr_values` in a
request is voluntary, so the token reports what happened rather than refusing.

### Revoked grants revoke their access tokens

User access tokens name the grant chain they came from. Replaying an authorization code, or reusing a rotated
refresh token, revokes that chain — and the bearer handler then refuses every access token issued from it, not
only the refresh tokens. This costs one primary-key lookup per bearer request.

Authorization:

| Route | Who | Rule |
|---|---|---|
| `/api/clients/{clientId}/users/{userId}/claims` | bearer token with `client_id` | token's `client_id` must equal `{clientId}`, or its `scope` contains `Admin:Scope` |
| `/api/me/claims` | session cookie or bearer token with `sub` | operates on the caller's `__authhoc__` claims only |

`{userId}` accepts either the user Id or the username. Bodies are JSON arrays of `{ "type", "value" }`.

### What a user may say about themselves

A self-asserted claim is released to relying parties, so users are held to an allowlist — the standard
profile and email claims, less the ones the server is authoritative for:

```
birthdate  email  family_name  gender  given_name  locale  middle_name
name  nickname  picture  profile  website  zoneinfo
```

Anything else is refused (400 from `/api/me/claims`, a form error at `/Account/Claims`), and each of these
holds a single value, so a second one is refused rather than silently ignored when the token is built.

Three standard claims are deliberately absent. `preferred_username` is an identifier clients key on, and the
server owns the username. `email_verified` means *the provider checked this*, so a user asserting it would be
stating something about the server's own actions that clients then trust. `updated_at` is maintained, not typed.

**Clients are not restricted.** A relying party may store any claim type for a user under its own `client_id`,
including `role`, `email_verified` or anything custom — that is a separate authority, and composition still
lets a client's claim override the user's. The list is derived from the claims AuthHoc's scopes can release,
so adding a scope widens it automatically and a user can never set a claim no client could ever receive.

Using the sample seed (`svc-client` / `svc-secret-change-me-at-least-32-chars`, user `alice`):

```bash
BASE=http://localhost:5000        # or :8080 in Docker

# 1. client_credentials token for the service client
TOKEN=$(curl -s -u svc-client:svc-secret-change-me-at-least-32-chars -d grant_type=client_credentials -d scope=api.read \
        $BASE/oidc/token | jq -r .access_token)

# 2. list svc-client's claims about alice
curl -s -H "Authorization: Bearer $TOKEN" $BASE/api/clients/svc-client/users/alice/claims
# [{"type":"role","value":"reader"}]

# 3. replace the whole set (PUT)
curl -s -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d '[{"type":"role","value":"editor"}]' $BASE/api/clients/svc-client/users/alice/claims

# 4. add without removing (PATCH)
curl -s -X PATCH -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d '[{"type":"department","value":"ops"}]' $BASE/api/clients/svc-client/users/alice/claims

# 5. delete one value, or every value of a type
curl -s -X DELETE -H "Authorization: Bearer $TOKEN" "$BASE/api/clients/svc-client/users/alice/claims/department?value=ops"
curl -s -X DELETE -H "Authorization: Bearer $TOKEN"  $BASE/api/clients/svc-client/users/alice/claims/department

# 6. another client's claims → 403 (unless the token carries authhoc.admin)
curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $TOKEN" $BASE/api/clients/other-client/users/alice/claims

# 7. the user's own claims (cookie from the browser, or a user bearer token from the code flow)
curl -s -H "Authorization: Bearer $USER_TOKEN" $BASE/api/me/claims
curl -s -X PATCH -H "Authorization: Bearer $USER_TOKEN" -H 'Content-Type: application/json' \
     -d '[{"type":"nickname","value":"ali"}]' $BASE/api/me/claims
curl -s -H "Authorization: Bearer $USER_TOKEN" "$BASE/api/me/claims/composed?client_id=svc-client"   # what svc-client sees
```

After step 3, `userinfo` for a token issued to `svc-client`'s users, and access tokens whose scope
releases `role`, carry `role=editor` for alice instead of her own `role=member`.

---

## 13. Admin API

All under `/api/admin`, policy `AuthHoc.Admin`: a bearer token whose `scope` contains `Admin:Scope`
(`authhoc.admin` — give a confidential client that scope in `AllowedScopes` and use
`client_credentials`), or the session cookie of a user with role `admin`. Responses never include
password hashes, secret hashes or TOTP secrets.

| Resource | Routes |
|---|---|
| Users | `GET /users?status=&q=&skip=&take=` (take ≤ 500) · `GET /users/{id}` · `POST /users` (`username`, `password?`, `roles`, `status`) · `PATCH /users/{id}` (status, roles, password reset, clear TOTP, set/clear certificate thumbprint/subject) · `DELETE /users/{id}` (cascades claims, passkeys and setup links) · `GET /users/{id}/passkeys` · `DELETE /users/{id}/passkeys/{passkeyId}` · `POST /users/{id}/setup-link` (`expiresAt?`; URL and token returned once) · `DELETE /users/{id}/setup-link` — see [Setup links](#setup-links) |
| Clients | `GET /clients` · `GET /clients/{id}` · `POST /clients` · `PUT /clients/{id}` · `DELETE /clients/{id}` · `POST /clients/{id}/secrets` (generates a secret, returns the plaintext **once**) · `DELETE /clients/{id}/secrets/{index}` |
| Resources | `GET /resources` · `GET /resources/{id}` · `POST /resources` · `PUT /resources/{id}` · `DELETE /resources/{id}` |
| Review | `GET /review` (users in `PendingReview`, with certificate subject/thumbprint) · `POST /review/{id}/approve` → Active · `POST /review/{id}/reject` → Disabled |
| Invitations | `GET /invitations?status=` · `GET /invitations/{id}` · `POST /invitations` (`uses`, `expiresAt?`, `label?`; token returned once) · `POST /invitations/{id}/revoke` · `DELETE /invitations/{id}` — see [section 10](#10-registration-and-invitations) |

`{id}` for users accepts Id or username.

```bash
ADMIN=$(curl -s -u ops-client:ops-secret -d grant_type=client_credentials -d scope=authhoc.admin $BASE/oidc/token | jq -r .access_token)
curl -s -H "Authorization: Bearer $ADMIN" $BASE/api/admin/review
curl -s -X POST -H "Authorization: Bearer $ADMIN" $BASE/api/admin/review/<userId>/approve
curl -s -X POST -H "Authorization: Bearer $ADMIN" $BASE/api/admin/clients/spa/secrets     # {"index":0,"secret":"…"} — plaintext shown once
```

---

## 14. Files in this directory

| File | Purpose |
|---|---|
| `INFRA-AS-CODE.md` | Declaring a deployment in a repository: settings, seed, secrets, bootstrap admin, CI check |
| `Dockerfile` | Three-stage image build; context is the repository root |
| `docker-compose.yml` | Single container, in-memory DB, sample seed, port 8080 |
| `docker-compose.postgres.yml` | Same plus `postgres:17` with healthcheck and persistent volume |
| `helm/authhoc-chart/` | Helm chart: Deployment, Service, Ingress, optional init Job and PodDisruptionBudget |
| `nginx-cert-headers.conf` | nginx TLS termination with optional client certificates and forwarded headers |
| `traefik-example.yml` | Traefik dynamic config: TLS options + `passTLSClientCert` middleware |
