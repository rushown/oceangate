# OceanGate

**A backend for apps, on top of [OceanBase](../oceanbase).** OceanGate is an HTTP
gateway that adds what a browser or mobile app needs to use OceanBase directly:

- **Auth**: email and password sign-up, short-lived access tokens, and rotating refresh tokens with reuse detection. Users can sign out everywhere, and admins can sign a user out or delete them.
- **Documents**: JSON collections with filters (`?done=eq.false&priority=gte.3`), paging, merge-patch updates, and optimistic locking (`If-Match`).
- **Storage**: public and private file buckets. Uploaded files are served sandboxed.
- **Realtime**: live insert, update and delete events over Server-Sent Events, filtered by each subscriber's read access.
- **Access rules**: `public`, `authenticated`, `owner` or `service`, per collection and bucket, for read, create, update and delete.
- **Raw key-value**: the OceanBase API for servers, confined to the gateway's own namespace.
- **A JavaScript SDK** at `/sdk/oceangate.js`, with no dependencies (browsers, Node 18+, Deno, Bun).
- **An admin dashboard** at `/admin/`.
- **Platform mode**: a developer console where anyone can create projects, each with its own API URL, keys, users, rules and isolated data.

It is one static Go binary with no dependencies beyond the standard library.

---

## Quick start

```bash
# 1. Run OceanBase
export OB_TOKEN=$(openssl rand -hex 32)
(cd ../oceanbase && make build && ./bin/oceanbase -token "$OB_TOKEN")

# 2. Run OceanGate
go build -o oceangate ./cmd/oceangate
export OCEANGATE_SECRET=$(./oceangate secret)      # keep it; rotating it revokes every key and session
export OCEANBASE_URLS=http://127.0.0.1:7070 OCEANBASE_TOKEN="$OB_TOKEN"
```

Then pick a mode.

**One app** (`serve`):

```bash
OCEANGATE_RULES=examples/rules.json OCEANGATE_CORS_ORIGINS='*' ./oceangate serve
./oceangate keys        # prints the anon key (for browsers) and the service key (servers only)
```

**Many projects with a developer console** (`platform`):

```bash
./oceangate platform
# open http://localhost:8080, create an account, then a project
```

Use it from a web page:

```html
<script type="module">
  import { createClient } from "http://localhost:8080/sdk/oceangate.js";
  const og = createClient("http://localhost:8080", ANON_KEY);   // platform: http://localhost:8080/p/<ref>

  await og.auth.signUp({ email: "ada@example.com", password: "correct horse" });
  const todos = og.collection("todos");
  const doc = await todos.insert({ title: "Buy milk", done: false });
  const { items } = await todos.list({ where: { done: false } });
  todos.subscribe((change) => console.log(change.type, change.doc));
</script>
```

---

## The developer console (platform mode)

`oceangate platform` serves the console at `/`. A developer signs up, clicks
**New project**, and gets:

| | |
|---|---|
| **Project URL** | `https://your-gateway/p/<ref>`: the full OceanGate API, scoped to the project |
| **Anon key** | safe to ship in web pages; the project's rules decide what it can do |
| **Service key** | bypasses all rules; keep it on servers |
| **Access rules** | edited in a form and live as soon as they're saved |
| **Code snippets** | browser, Node, `.env`, `curl` and `fetch`, with the real URL and key filled in |
| **Data browser** | the project's users, documents and files |

Each project has its own secret, so its own keys and users. A token from
one project is rejected by every other. Project data lives under `p/<ref>/` in
OceanBase. Project secrets are stored encrypted (AES-GCM) with a key derived from
`OCEANGATE_SECRET`, so don't change that secret once projects exist.
**Regenerate keys** issues new keys and signs every user of that project out.
**Delete** removes the project and purges all of its keys from OceanBase.

Several gateway instances can serve the same platform: each re-reads a project's
record at most every 5 s, so rule changes, key rotations and deletions reach all
instances within that time.

Console API (bearer token = a developer's access token from `/platform/v1/auth/*`):

```
GET    /api/bootstrap                      developer-auth anon key (public)
GET    /api/projects                       your projects
POST   /api/projects                       {"name", "rules"?} → project with keys
GET    /api/projects/{ref}                 project with keys, rules, CORS origins
PATCH  /api/projects/{ref}                 {"name"?, "rules"?, "cors_origins"?}
POST   /api/projects/{ref}/rotate-keys     new keys; signs every project user out
DELETE /api/projects/{ref}                 delete and purge data
```

---

## Access rules

```json
{
  "collections": {
    "todos": { "read": "owner",  "write": "owner" },
    "posts": { "read": "public", "write": "authenticated", "update": "owner", "delete": "owner" }
  },
  "buckets": {
    "avatars": { "read": "public", "write": "owner" },
    "private": { "read": "owner",  "write": "owner" }
  },
  "default": { "read": "service", "write": "service" },
  "signup": true
}
```

| level | who |
|---|---|
| `public` | anyone with the anon key. For bucket reads, anyone at all: no key needed, so `<img src>` works |
| `authenticated` | any signed-in user |
| `owner` | documents: the user who created it. Files: paths whose first segment is the user's id (`<uid>/avatar.png`) |
| `service` | only the service key |

`write` is shorthand for `create`, `update` and `delete`. Collections and buckets
that aren't listed use `default`, which is service-only unless you set it.
Other users' owner-only documents read as `404`, not `403`, so their existence isn't
revealed. Unknown fields in the rules (typos such as `"colections"`) are rejected.

---

## HTTP API

Send the anon key (or service key) as `apikey: <key>`, and a signed-in user's access
token as `Authorization: Bearer <token>`. `EventSource` and `<img>` URLs can use
`?access_token=` instead. In platform mode, prefix every path with `/p/<ref>`.

```
POST   /v1/auth/signup                     {"email","password","metadata"?} → session
POST   /v1/auth/token                      {"grant_type":"password","email","password"} | {"grant_type":"refresh_token","refresh_token"}
POST   /v1/auth/logout                     {"refresh_token"?, "scope":"local"|"global"}
GET    /v1/auth/user                       the signed-in user
PATCH  /v1/auth/user                       {"metadata"?} | {"password","current_password"} (signs other sessions out)

POST   /v1/collections/{c}[?id=]           insert → 201 doc
GET    /v1/collections/{c}?f=op.v&limit=&after=   list (oldest first) → {"items","next"}
GET    /v1/collections/{c}/{id}            get (ETag; If-None-Match → 304)
PUT    /v1/collections/{c}/{id}            replace or create
PATCH  /v1/collections/{c}/{id}            JSON merge patch (null deletes a field)
DELETE /v1/collections/{c}/{id}            (all writes accept If-Match: "<version>")

PUT    /v1/storage/{bucket}/{path}         upload or replace (POST = create only, 409 if it exists)
GET    /v1/storage/{bucket}/{path}         download (?download for an attachment)
GET    /v1/storage/{bucket}?prefix=        list → {"files","next"}
DELETE /v1/storage/{bucket}/{path}

GET    /v1/realtime?collections=a,b        Server-Sent Events: "change" {type, collection, doc}

GET|PUT|DELETE /v1/kv/{key}, GET /v1/scan, POST /v1/batch, POST /v1/txn     service key; OceanBase API under <prefix>kv/
GET    /v1/admin/users, POST /v1/admin/users, GET|DELETE /v1/admin/users/{id},
POST   /v1/admin/users/{id}/logout, GET /v1/admin/config                    service key
GET    /health, /ready (OceanBase reachable), /metrics (service key; Prometheus format)
```

Filter operators: `eq neq gt gte lt lte like ilike in is`. `like` and `ilike` use `*` and `?`
globs, `in` takes a comma list, and `is` takes `null|true|false`. Dots reach into nested
fields (`?address.city=eq.Oslo`).

Errors look like `{"error": "...", "code": "..."}`. Expired tokens return `401 token_expired`,
and the SDK refreshes and retries on its own. A database outage returns `503`, never
`401`, so clients keep their sessions.

---

## Configuration

Every flag has an environment variable; run `oceangate serve -h` or `oceangate platform -h`.

| env | default | |
|---|---|---|
| `OCEANGATE_SECRET` / `OCEANGATE_SECRET_FILE` | (required) | at least 32 characters; signs tokens (and in platform mode encrypts project secrets) |
| `OCEANBASE_URLS` | (required) | comma-separated node URLs; reads fail over between nodes, writes are never sent twice |
| `OCEANBASE_TOKEN`, `OCEANBASE_CA_FILE`, `OCEANBASE_TIMEOUT` | | OceanBase bearer token, CA bundle, request timeout (10s) |
| `OCEANGATE_ADDR` | `:8080` | listen address |
| `OCEANGATE_TLS_CERT`, `OCEANGATE_TLS_KEY` | | serve HTTPS directly |
| `OCEANGATE_TRUST_PROXY` | `false` | take client IPs from `X-Forwarded-For` (only behind a proxy that sets it) |
| `OCEANGATE_ACCESS_TTL` / `OCEANGATE_REFRESH_TTL` | `1h` / `720h` | token lifetimes |
| `OCEANGATE_AUTH_RATE` | `30` | sign-in/sign-up attempts per IP per minute |
| `OCEANGATE_MAX_DOC_BYTES` / `OCEANGATE_MAX_FILE_BYTES` | 1 MB / 16 MB | size limits |
| `OCEANGATE_LOG_LEVEL` / `OCEANGATE_LOG_FORMAT` | `info` / `json` | |
| **serve only** | | |
| `OCEANGATE_RULES` | | rules JSON file (without it, everything needs the service key) |
| `OCEANGATE_CORS_ORIGINS` | | comma-separated browser origins, or `*` |
| `OCEANGATE_PREFIX` | `og/` | key namespace in OceanBase |
| **platform only** | | |
| `OCEANGATE_MAX_PROJECTS` | `10` | projects per developer |
| `OCEANGATE_DEV_SIGNUP` | `true` | whether anyone may create a developer account |

---

## Running in production

```bash
docker build -t oceangate .
docker run -p 8080:8080 -e OCEANGATE_SECRET_FILE=/run/secrets/og -e OCEANBASE_URLS=... oceangate platform
```

The image is distroless and runs as non-root. Its `HEALTHCHECK` runs `oceangate health`.

- Put TLS in front (or use `OCEANGATE_TLS_CERT`). Set `OCEANGATE_TRUST_PROXY=true` only behind a proxy you control.
- Use `/health` for liveness and `/ready` for readiness, since `/ready` checks OceanBase.
- On SIGTERM the gateway ends realtime streams and drains in-flight requests (up to 25 s).
- Read and write timeouts are 2 minutes (realtime streams are exempt), and the header read timeout is 10 s.
- Passwords are hashed with PBKDF2-SHA256 at 600,000 iterations, with hashing concurrency capped at the CPU count. Sign-in takes the same time whether or not the email exists.

**Known limits**

- Realtime events reach only subscribers connected to the same gateway instance. With several instances behind a load balancer, clients see changes made through their own instance. Run one instance or use sticky sessions if that matters.
- There is no email verification or password reset yet.
- List filters are evaluated in the gateway, and a list request examines at most 5,000 stored documents before returning a `next` cursor.

---

## Development

```bash
go test -race ./...        # unit tests against an in-memory fake OceanBase
scripts/e2e.sh             # real OceanBase (../oceanbase): every SDK call, in serve and platform mode
scripts/ui-test.sh         # headless browser through the console (needs playwright-core and Chrome)
```

```
cmd/oceangate        CLI: serve, platform, secret, keys, health
internal/gate        the gateway: auth, rules, documents, storage, realtime, kv
internal/platform    multi-project mode and the console API
internal/ob          OceanBase HTTP client with node failover
internal/obtest      in-memory fake OceanBase for tests
web/sdk              JavaScript SDK
web/admin            admin dashboard (data browser)
web/console          developer console
examples             rules.json and the end-to-end SDK test
```
