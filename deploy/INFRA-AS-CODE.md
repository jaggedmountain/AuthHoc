# AuthHoc as code

How to declare a whole AuthHoc deployment in a repository — settings, clients, APIs, administrators — so that a
pipeline can stand it up, change it and rebuild it with nothing done by hand and no plaintext secret committed.
[`README.md`](README.md) is the full reference; this guide is the path through it, with links to the details.

1. [What goes where](#1-what-goes-where)
2. [A repository layout](#2-a-repository-layout)
3. [Settings](#3-settings)
4. [Declared state: the seed](#4-declared-state-the-seed)
5. [Secrets](#5-secrets)
6. [The first administrator](#6-the-first-administrator)
7. [Deploying it](#7-deploying-it)
8. [Changing things later](#8-changing-things-later)
9. [Checking a change before it ships](#9-checking-a-change-before-it-ships)

---

## 1. What goes where

Everything AuthHoc knows falls into one of four kinds, and each has one home:

| Kind | Examples | Home | Who changes it |
|---|---|---|---|
| **Settings** | issuer, database, proxy trust, registration rules, lockout | Environment variables or `appsettings.*.json` | The repository, at deploy |
| **Declared state** | clients, API resources, service accounts, bootstrap admins, fixed claims | The seed file (`Seed:File`) | The repository, re-applied at every start |
| **Secrets** | data-at-rest key, database password, client secrets | A secret store, handed in as env vars or mounted files | The secret store; the repository holds only references and hashes |
| **Runtime state** | people's accounts, passkeys, TOTP, sessions, grants, consent, invitations, setup links | The database | People and administrators, through the app and the Admin API |

The line that matters is between the last two rows and the first two. Runtime state is never declared: a
redeploy must not reset someone's passkeys, and the database is the only copy of it — back the database up.
Declared state, on the other hand, can be rebuilt from the repository at any time.

## 2. A repository layout

```text
infra/authhoc/
├── authhoc.env            # settings (no secrets)
├── seed.json              # declared state (hashes and secret references only)
└── k8s/ or compose.yml    # how it runs
```

The secret store holds, at minimum: the data-at-rest key, the database connection string, and the plaintext of
any client secret AuthHoc's own seed reads from a file or variable.

## 3. Settings

The smallest production configuration:

```bash
# authhoc.env
ASPNETCORE_ENVIRONMENT=Production
Oidc__Issuer=https://auth.example.com          # or leave unset and list hosts in AllowedHosts (README §2)
Proxy__UseForwardedHeaders=true                # behind a TLS-terminating proxy (README §7)
Seed__File=/etc/authhoc/seed.json
# From the secret store:
#   Database__ConnectionString=postgres://authhoc:…@db:5432/authhoc
#   DataAtRest__EncryptionKey=<openssl rand -base64 32>
```

Common additions, all optional — every key is in [README §2](README.md#2-configuration-keys):

```bash
Authentication__Registration__RequireInvitation=true   # no anonymous sign-ups
Authentication__Registration__Enabled=false            # accounts only from the seed and the Admin API
Authentication__RequireTotp=true                       # every session two-factor
Authentication__Passkey__RelyingPartyId=example.com    # passkeys shared across subdomains — fix it before people enroll
```

Two settings are hard to change after people start using the deployment, so decide them first: the issuer
(tokens and clients are bound to it) and `Authentication:Passkey:RelyingPartyId` (changing it invalidates
every registered passkey).

## 4. Declared state: the seed

The seed is JSON in the shape of [`seed.example.json`](../src/AuthHoc/seed.example.json), described field by
field in [README §4](README.md#4-seeding). It is imported at every start, so the file *is* the definition: what
it says is what runs. Each kind of entry is owned differently:

| Entry | Matched by | At every start | Removed from the seed |
|---|---|---|---|
| `Clients` | `Id` | Fully overwritten. Read-only in the Admin API and admin pages | Handed over to the Admin API — **not deleted** |
| `Resources` | `Id` | Fully overwritten. Read-only in the Admin API and admin pages | Handed over to the Admin API — **not deleted** |
| `Users` | `Id`, else `Username` | `Roles` and `Status` re-applied; `Password`, `Totp` and certificate fields only when given | Left as they are |
| `Claims` | user, client, type and value | Added when missing | Never removed |

So a client or resource is either code or runtime state, never both: an administrator can't drift a seeded
client, and a client created in the admin pages is untouched by deploys. To delete a seeded client, remove it
from the seed, deploy, then delete it through the Admin API.

A client, with every member the seed understands:

```jsonc
{
  "Id": "orders-web",
  "Name": "Orders",                                  // shown on the consent page
  "Secrets": [ { "FromFile": "/run/secrets/orders-web" } ],   // empty = public client (PKCE)
  "RedirectUris": [ "https://orders.example.com/signin-oidc" ],
  "PostLogoutRedirectUris": [ "https://orders.example.com/" ],
  "FrontchannelLogoutUri": "https://orders.example.com/signout-oidc",   // optional, README §11a
  "BackchannelLogoutUri": "https://orders.example.com/bc-logout",       // optional, README §11a
  "AllowedGrants": "authorization_code refresh_token",
  "AllowedScopes": "openid profile email offline_access orders.read",
  "RequirePkce": true,
  "SkipConsent": true,                               // first-party app
  "IdTokenScopes": "",
  "Durations": { "AccessToken": "15m", "RefreshAbsolute": "30d" }   // omitted ones take defaults
}
```

`Seed:Inline` takes the same shape from configuration and is applied after the file, so an inline entry with
the same key replaces the file's — including members it leaves out. Use it for the odd value that must come
from the environment, and repeat the whole entry.

## 5. Secrets

Nothing in `authhoc.env` or `seed.json` needs to be secret:

| Secret | How it reaches AuthHoc |
|---|---|
| Data-at-rest key | `DataAtRest__EncryptionKey` from the secret store. The one secret that can't be regenerated: lose it and every TOTP enrollment is gone ([README §6](README.md#6-the-data-at-rest-key-the-one-secret-to-keep)) |
| Database credentials | Inside `Database__ConnectionString`, from the secret store. A separate DDL-privileged one for the migration job if wanted ([README §4a](README.md#4a-schema-and-migrations)) |
| Client secrets | In the seed as `{ "Hash": "<sha256>" }` — the client gets the plaintext, AuthHoc only the hash — or `{ "FromFile": … }` / `{ "FromEnv": … }` to read the plaintext at start ([README §4, Client secrets](README.md#client-secrets)) |
| Signing keys | None to manage: generated, stored wrapped by the data-at-rest key, rotated automatically. `Oidc:SigningKeyFile` only to pin a key of one's own |

Generate a client secret once, keep the plaintext in the secret store for the client, and commit the hash:

```bash
SECRET=$(openssl rand -base64 32)                 # store this for the client app
printf %s "$SECRET" | sha256sum | cut -d' ' -f1   # commit this as { "Hash": "…" }
```

To rotate, list the new hash beside the old one with an `ExpiresAt` on the old, roll the client, then drop the
old entry.

## 6. The first administrator

Someone has to be able to administer the deployment before any person has an account. Two ways, both without a
password in the repository:

**A service client (no human password at all).** Seed a confidential client allowed the admin scope, its
secret from the secret store:

```jsonc
{ "Id": "ops", "Secrets": [ { "FromFile": "/run/secrets/authhoc-ops" } ],
  "AllowedGrants": "client_credentials", "AllowedScopes": "authhoc.admin", "SkipConsent": true }
```

The pipeline then creates people's accounts through the Admin API, each with no password, and sends each person
a single-use passkey setup link ([README §9, Setup links](README.md#setup-links)):

```bash
ADMIN=$(curl -s -u ops:"$OPS_SECRET" -d grant_type=client_credentials -d scope=authhoc.admin \
        https://auth.example.com/oidc/token | jq -r .access_token)
curl -s -X POST -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
     -d '{"username":"jo","roles":"admin"}' https://auth.example.com/api/admin/users
curl -s -X POST -H "Authorization: Bearer $ADMIN" https://auth.example.com/api/admin/users/jo/setup-link
# → { "url": "https://auth.example.com/Setup?token=…", … }  — deliver it to jo
```

Those accounts are runtime state: the pipeline creates them once, and redeploys leave them alone.

**A seeded admin user.** Declare the user in the seed without a password, and supply the password inline from
the secret store — repeating the whole entry, since inline replaces the file's:

```bash
Seed__Inline__Users__0__Username=admin
Seed__Inline__Users__0__Roles=admin
Seed__Inline__Users__0__Password=<from the secret store>   # re-applied at every start
```

The seed then owns that password: changing it in the store and redeploying changes it; changing it anywhere
else lasts only until the next start.

## 7. Deploying it

**One instance.** A normal start migrates the schema, applies the seed and serves:

```yaml
# compose.yml
services:
  authhoc:
    image: authhoc:1.0
    env_file: authhoc.env
    environment:
      Database__ConnectionString: ${AUTHHOC_DB:?}
      DataAtRest__EncryptionKey: ${AUTHHOC_DATA_KEY:?}
    volumes:
      - ./seed.json:/etc/authhoc/seed.json:ro
    secrets: [ orders-web, authhoc-ops ]
secrets:
  orders-web: { file: ./secrets/orders-web }        # not in git
  authhoc-ops: { file: ./secrets/authhoc-ops }
```

**Several replicas.** Migrate and seed exactly once per deploy, as a job, and start the serving replicas
without a seed — they leave ownership exactly as the job set it. The Helm chart does exactly this with
`initJob.enabled=true` ([README §1](README.md#kubernetes-helm)); spelled out, it is:

```yaml
# Kubernetes, abbreviated
apiVersion: batch/v1
kind: Job
metadata: { name: authhoc-init }      # per release, e.g. a Helm pre-upgrade hook
spec:
  template:
    spec:
      restartPolicy: Never
      containers:
        - name: init
          image: authhoc:1.0
          envFrom: [ { configMapRef: { name: authhoc-settings } } ]
          env:
            - { name: Database__InitOnly, value: "true" }      # migrate + seed, then exit 0
            - { name: Seed__File, value: /etc/authhoc/seed.json }
            - name: Database__ConnectionString
              valueFrom: { secretKeyRef: { name: authhoc, key: connection } }
            - name: DataAtRest__EncryptionKey
              valueFrom: { secretKeyRef: { name: authhoc, key: data-key } }
          volumeMounts:
            - { name: seed, mountPath: /etc/authhoc, readOnly: true }
            - { name: client-secrets, mountPath: /run/secrets, readOnly: true }
      volumes:
        - { name: seed, configMap: { name: authhoc-seed } }
        - { name: client-secrets, secret: { secretName: authhoc-client-secrets } }
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: authhoc }
spec:
  replicas: 3
  template:
    spec:
      containers:
        - name: authhoc
          image: authhoc:1.0
          envFrom: [ { configMapRef: { name: authhoc-settings } } ]     # no Seed__File here
          env:
            - name: Database__ConnectionString
              valueFrom: { secretKeyRef: { name: authhoc, key: connection } }
            - name: DataAtRest__EncryptionKey
              valueFrom: { secretKeyRef: { name: authhoc, key: data-key } }
          ports: [ { containerPort: 8080 } ]
          readinessProbe: { httpGet: { path: /.well-known/openid-configuration, port: 8080 } }
```

Replicas share everything through the database — signing keys, the Data Protection ring, sessions — so they need
no shared volume and no sticky sessions. To keep schema changes on a privileged connection of their own, add a
`Database__MigrateOnly=true` job or init container before the init job ([README §4a](README.md#4a-schema-and-migrations)).

## 8. Changing things later

| Change | How |
|---|---|
| A client's redirect URIs, scopes, lifetimes, logout URIs | Edit the seed, deploy. Applied at the next start (or init job) |
| Add an API or a scope | Add to `Resources` and to the clients' `AllowedScopes`, deploy |
| Rotate a client secret | New `Hash` beside the old, old one with `ExpiresAt`; roll the client; remove the old |
| Retire a client | Remove it from the seed and deploy — it becomes editable — then `DELETE /api/admin/clients/{id}` |
| Rotate the data-at-rest key | New key in `DataAtRest__EncryptionKey`, old one in `DataAtRest__PreviousEncryptionKeys__0`; deploy; drop the old once the log reports nothing left to re-wrap ([README §6](README.md#rotating-the-key)) |
| Move to a new image version | Deploy it; the start (or init job) applies any new migrations first |
| Restore after losing the cluster | Restore the database, redeploy the same repository and the same data-at-rest key |

## 9. Checking a change before it ships

The seed is validated when it is applied, and a bad one stops the process with a message naming the entry. Run
that check in CI against a throwaway in-memory database — no key, no network, a few seconds:

```bash
docker run --rm \
  -e ASPNETCORE_ENVIRONMENT=Production -e Oidc__Issuer=https://auth.example.com \
  -e Database__InitOnly=true -e Seed__File=/seed.json \
  -v "$PWD/infra/authhoc/seed.json:/seed.json:ro" \
  authhoc:1.0
# exit 0: the seed applies. Non-zero: the log says which client, resource or user is wrong, and why.
```

Secrets the seed reads with `FromFile` or `FromEnv` must exist for the check too; give it dummy values of the
right shape (32 characters or more).
