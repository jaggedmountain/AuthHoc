<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="src/AuthHoc/wwwroot/img/authhoc-lockup-stacked-dark.svg">
    <img src="src/AuthHoc/wwwroot/img/authhoc-lockup-stacked-light.svg" alt="AuthHoc" width="200">
  </picture>
</h1>

An OAuth 2 / OpenID Connect server for ad-hoc deployments: one ASP.NET Core 10 process, one container,
one config file. It issues tokens, signs users in with password, TOTP or client certificate, and exposes
a Claims API so relying parties can attach their own per-user claims that compose over the user's own.

- Configuration & deployment reference: [`deploy/README.md`](deploy/README.md)
- Declaring a deployment in a repository: [`deploy/INFRA-AS-CODE.md`](deploy/INFRA-AS-CODE.md)

## Install

```bash
docker pull docker.io/<namespace>/authhoc:latest                  # linux/amd64 and linux/arm64
helm install authhoc oci://registry-1.docker.io/<namespace>/authhoc-chart --version <version>
```

The image and the chart are published together for every release; [`deploy/README.md`](deploy/README.md#1-running-it)
covers both, and the chart's [`values.yaml`](deploy/helm/authhoc-chart/values.yaml) documents every value.

## Quick start

```bash
# from source (Development: in-memory DB, seeds seed.example.json, plain http)
dotnet run --project src/AuthHoc          # http://localhost:5000
dotnet test

# container
docker compose -f deploy/docker-compose.yml up --build            # http://localhost:8080
docker compose -f deploy/docker-compose.postgres.yml up --build   # same, backed by postgres:17
```

Sample accounts from `src/AuthHoc/seed.example.json`: `admin` / `admin-password-change-me` (role
`admin`), `alice` / `alice-password-change-me`; public client `spa` (PKCE, redirect
`http://localhost:3000/cb`); confidential client `svc-client` / `svc-secret-change-me-at-least-32-chars` (`client_credentials`,
scopes `api.read api.write`).

```bash
curl -s localhost:5000/.well-known/openid-configuration | jq .issuer
TOKEN=$(curl -s -u svc-client:svc-secret-change-me-at-least-32-chars -d grant_type=client_credentials -d scope=api.read localhost:5000/oidc/token | jq -r .access_token)
curl -s -H "Authorization: Bearer $TOKEN" localhost:5000/api/clients/svc-client/users/alice/claims
```

Tailwind CSS builds automatically before `dotnet build` when `npm` is on the path (first run installs
`node_modules`). Without Node the build still succeeds; pass `-p:SkipTailwind=true` to skip explicitly.

## What it does

| Area | v1 |
|---|---|
| OIDC | `authorization_code` + PKCE (S256), `client_credentials`, `refresh_token` (rotating, sliding/absolute lifetimes), device flow (RFC 8628) for TVs and CLIs; discovery + JWKS per request host; RS256 keys generated automatically and rotated at half-life |
| Sign-in | passkeys (WebAuthn, passwordless and usernameless), password, password + TOTP (RFC 6238, self-enrollment with QR), client certificate |
| Claims | per-user, per-client claims; user-owned (`__authhoc__`) claims composed with client claims; REST API for clients (`/api/clients/{clientId}/users/{userId}/claims`) and users (`/api/me/claims`) |
| Accounts | self-registration at `/Register`: uninvited sign-ups wait in an approval queue, an admin-issued invitation (expiring, use-counted) pre-approves them |
| Admin | seeding from JSON/config; `/api/admin/{users,clients,resources,review,invitations}` behind a scope or the `admin` role |
| Storage | EF Core: in-memory, PostgreSQL or SQL Server, chosen by connection-string scheme; schema versioned with migrations, applied at startup or by a separate `MigrateOnly` job |
| Hosting | Kestrel, with or without nginx/Traefik; sub-path via `PathBase`; forwarded headers |

## Configuration at a glance

Everything is a key in `appsettings.json` or an environment variable with `__` separators.
`src/AuthHoc/appsettings.example.jsonc` lists every key with its default; the table in
[`deploy/README.md`](deploy/README.md#2-configuration-keys) is the reference. The ones that matter first:

```bash
Database__ConnectionString=postgres://authhoc:pw@db:5432/authhoc?sslmode=disable   # or memory://x, sqlserver://…
Seed__File=/etc/authhoc/seed.json
Proxy__UseForwardedHeaders=true               # behind nginx/traefik
Proxy__KnownProxies__0=10.0.0.2               # optional, default allows RFC1918 proxies
```

## The authentication modes

| Mode | How | Configure |
|---|---|---|
| Passkey | WebAuthn. Enroll at `/Account/Passkeys`, then sign in with no username or password at all | on by default; `Authentication:Passkey:*`. Needs HTTPS (or localhost) |
| Password (+ TOTP) | Login page, session cookie. TOTP optional per user, enrolled at `/Account/Totp` | on by default; `Authentication:Password:MinLength`, `Authentication:CookieLifetimeMinutes` |
| Certificate at Kestrel | TLS terminates in the app; client cert read from the connection and chain-validated against a private trust store | `Authentication:Certificate:Mode=Kestrel`, `TrustStore`, `Kestrel:Certificates:Default:*` |
| Certificate via proxy headers | nginx/Traefik terminates TLS and forwards the cert (and optionally subject + verify result) in headers | `Authentication:Certificate:Mode=Header`, `TrustStore`, `Headers:*`; **app must be reachable only through the proxy** |

Unknown but valid certificates either self-register (`AutoRegister=true`) or wait in `PendingReview`
for an admin to approve. Details, nginx and Traefik snippets, and the security caveats are in
[`deploy/README.md`](deploy/README.md#8-certificate-modes).

## Layout

```
src/AuthHoc/        the app: Domain, Data, Oidc, Claims, Authentication, Admin, Pages (Razor + Tailwind)
tests/AuthHoc.Tests xunit
deploy/             Dockerfile, compose files, Helm chart, nginx/traefik snippets, configuration reference
.github/workflows/  CI (tests, image build, chart lint) and releases
```

Vertical slices, one purpose per file; `AuthHoc.Oidc` and `AuthHoc.Claims` only depend on `Domain` and
`Abstractions` so they can be broken out into libraries later.

## Releasing

Push a tag `vX.Y.Z` (or `vX.Y.Z-rc.1`). [`release.yml`](.github/workflows/release.yml) runs CI, then publishes
the multi-arch image as `<namespace>/authhoc:X.Y.Z` (and moves `X.Y`, `X` and `latest` for a full release), the
chart as `<namespace>/authhoc-chart` version `X.Y.Z`, and a GitHub release. It needs the repository variables
`DOCKERHUB_NAMESPACE` and `DOCKERHUB_USERNAME` and the secret `DOCKERHUB_TOKEN` (a Docker Hub access token with
Read & Write scope).

## License

[Apache License 2.0](LICENSE).
