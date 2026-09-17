# AuthHoc — deployment & configuration

> Phase-0 stub. Agent G expands this into the full reference (Docker, compose, nginx/traefik cert headers, seeding, Claims API examples).

## Configuration keys

All keys can be set in `appsettings.json` or as environment variables with `__` separators
(`Oidc__Path`, `Authentication__Certificate__Mode`, `Database__ConnectionString`).

| Key | Default | Purpose |
|---|---|---|
| `PathBase` | `""` | Virtual directory when hosted under a sub-path |
| `Database:ConnectionString` | `memory://authhoc` | `memory://name`, `postgres://user:pw@host:port/db`, `sqlserver://user:pw@host:port/db`, or a native string with `Provider` |
| `Database:Provider` | null | `InMemory` / `PostgreSQL` / `SqlServer` — only when the connection string has no scheme |
| `Database:InitOnly` | false | Create + seed, then exit |
| `Seed:File` | null | Seed JSON path (see `seed.example.json`) |
| `Seed:Inline` | null | Same shape, bound from configuration |
| `Oidc:Path` | `/oidc` | Prefix for authorize/token/userinfo/endsession |
| `Oidc:Issuer` | null | Fixed issuer; null derives from request host |
| `Oidc:KeyLifetimeDays` | 90 | Auto-generated keys rotate at half-life |
| `Oidc:SigningKeyFile` | null | PEM private key; disables rotation |
| `Oidc:DiscoveryCacheMinutes` | 60 | Per-host discovery document cache |
| `Oidc:RequireHttps` | true | Secure cookies, https metadata |
| `Authentication:CookieLifetimeMinutes` | 480 | Session cookie lifetime (sliding) |
| `Authentication:Password:MinLength` | 12 | |
| `Authentication:Certificate:Mode` | `None` | `None` / `Kestrel` / `Header` |
| `Authentication:Certificate:Headers:*` | `X-SSL-Client-Cert`, `X-SSL-Client-S-DN`, `X-SSL-Client-Verify` | Header names in `Header` mode |
| `Authentication:Certificate:VerifySuccessValue` | `SUCCESS` | Value of the verify header meaning "proxy validated the chain" |
| `Authentication:Certificate:TrustStore` | null | PEM bundle or directory of trust anchors |
| `Authentication:Certificate:TrustSubjectAssertion` | false | Accept subject + verify headers without a full cert |
| `Authentication:Certificate:AutoRegister` | false | Unknown valid cert → Active user; off → PendingReview |
| `Proxy:UseForwardedHeaders` | false | Honor `X-Forwarded-*` |
| `Proxy:KnownNetworks` / `KnownProxies` | `[]` | CIDRs / IPs allowed to set forwarded headers |
| `Admin:Scope` | `authhoc.admin` | Scope granting cross-client Claims API + Admin API |
