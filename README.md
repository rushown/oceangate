<div align="center">

# 🌊 OceanGate

**An app backend for [OceanBase](../oceanbase): auth, documents, files, realtime and access rules over plain HTTP.**

Create a project, get an API URL and keys, and use the database straight from your web app.

[Quick start](#quick-start) · [Console](#the-developer-console) · [JavaScript SDK](#javascript-sdk) · [REST API](#rest-api) · [Access rules](#access-rules) · [Deploy](#deploying)

![The OceanGate developer console](docs/images/console-api.png)

</div>

---

## What is it?

[OceanBase](../oceanbase) is a fast, replicated key-value database you talk to over HTTP.
It's built for servers: anyone holding its token can read and write everything.

OceanGate sits in front of it and adds what an app needs to use the data **directly from a
browser**, without writing a backend:

| | |
|---|---|
| 🔐 **Auth** | Email and password sign-up and sign-in, short-lived access tokens, rotating refresh tokens, sign-out on every device |
| 📄 **Documents** | JSON collections with filters, paging, merge-patch updates and optimistic locking |
| 🗂️ **Storage** | Public and private file buckets; uploads are served sandboxed |
| ⚡ **Realtime** | Live insert, update and delete events over Server-Sent Events, filtered by each viewer's access |
| 🛡️ **Access rules** | `public`, `authenticated`, `owner` or `service`, per collection and bucket, per operation |
| 🧰 **Developer console** | Create projects, copy keys and ready-made code, edit rules, browse data |
| 📦 **JS SDK** | One file with no dependencies, for browsers, Node 18+, Deno and Bun |

It is a single static Go binary, using only the standard library.

---

## Contents

- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [The developer console](#the-developer-console)
- [JavaScript SDK](#javascript-sdk)
- [Access rules](#access-rules)
- [REST API](#rest-api)
- [Configuration](#configuration)
- [Deploying](#deploying)
- [Security model](#security-model)
- [Limitations](#limitations)
- [Development](#development)

---

## Quick start

**Requirements:** Go 1.24+ and an OceanBase node (`../oceanbase`).

```bash
# 1. Start OceanBase
export OB_TOKEN=$(openssl rand -hex 32)
(cd ../oceanbase && make build && ./bin/oceanbase -token "$OB_TOKEN") &

# 2. Build OceanGate and create a secret (keep it! see "Security model")
go build -o oceangate ./cmd/oceangate
export OCEANGATE_SECRET=$(./oceangate secret)
export OCEANBASE_URLS=http://127.0.0.1:7070 OCEANBASE_TOKEN=$OB_TOKEN

# 3. Run it
./oceangate platform
```

Open **http://localhost:8080**, create an account, then click **New project**. You get a
project URL, an anon key and code you can paste straight into your app:

```html
<script type="module">
  import { createClient } from "http://localhost:8080/sdk/oceangate.js";

  const og = createClient("http://localhost:8080/p/<project-ref>", "<anon-key>");

  await og.auth.signUp({ email: "ada@example.com", password: "correct horse" });

  const todos = og.collection("todos");
  await todos.insert({ title: "Buy milk", done: false });
  const { items } = await todos.list({ where: { done: false } });

  todos.subscribe((change) => console.log(change.type, change.doc));
</script>
```

### Two ways to run

| | `oceangate platform` | `oceangate serve` |
|---|---|---|
| For | Hosting many apps, with a self-service console | One app you configure yourself |
| API URL | `https://gateway/p/<ref>` per project | `https://gateway` |
| Keys | Generated per project in the console | `oceangate keys` (derived from the secret) |
| Rules | Edited in the console, applied live | A JSON file (`OCEANGATE_RULES`) |
| Data in OceanBase | `p/<ref>/…` per project | `og/…` (`OCEANGATE_PREFIX`) |

Single-app mode:

```bash
OCEANGATE_RULES=examples/rules.json OCEANGATE_CORS_ORIGINS='*' ./oceangate serve
./oceangate keys        # anon key (for browsers) and service key (servers only)
```

---

## How it works

```mermaid
flowchart LR
    subgraph Clients
      B["Web app<br/>(anon key + user token)"]
      S["Your server<br/>(service key)"]
      D["Developer<br/>(console)"]
    end
    subgraph OceanGate
      C["Console + /api"]
      P1["/p/ref-1<br/>project gateway"]
      P2["/p/ref-2<br/>project gateway"]
    end
    OB[("OceanBase cluster")]
    D --> C
    B --> P1
    S --> P2
    C -- "platform/…" --> OB
    P1 -- "p/ref-1/…" --> OB
    P2 -- "p/ref-2/…" --> OB
```

Every request carries an **API key**: a signed token naming a role.

- **Anon key** (`anon`): public. Ship it in your web page. It can do only what your rules allow.
- **User access token** (`authenticated`): issued at sign-in, sent as `Authorization: Bearer …`. It identifies the user for `owner` rules.
- **Service key** (`service_role`): bypasses every rule. Use it only on servers.

The gateway checks the token, applies the collection's or bucket's rule, and reads or
writes OceanBase under the project's namespace. Documents, files and users are ordinary
OceanBase keys:

```
p/<ref>/auth/users/<id>        user record (PBKDF2 password hash)
p/<ref>/auth/refresh/<sha256>  refresh token, with a TTL; deleted on use
p/<ref>/doc/<collection>/<id>  {"id","owner","created_at","updated_at","data"}
p/<ref>/file/<bucket>/<path>   file bytes, with their Content-Type
p/<ref>/kv/<key>               raw key-value data (service key)
```

---

## The developer console

`oceangate platform` serves the console at `/`.

<table>
<tr>
<td width="50%"><img src="docs/images/console-landing.png" alt="Sign in"></td>
<td width="50%"><img src="docs/images/console-rules.png" alt="Access rules editor"></td>
</tr>
<tr>
<td align="center"><sub>Sign up and sign in</sub></td>
<td align="center"><sub>Access rules, live as soon as they're saved</sub></td>
</tr>
</table>

Each project has four tabs:

- **API & keys**: the project URL, the anon key, and the service key (hidden until you reveal it). It has a **Test connection** button, and code for the browser, Node, `.env`, `curl` and `fetch` with your real URL and key filled in.
- **Access rules**: a form for collections and buckets, open or closed sign-up, and allowed browser origins (CORS).
- **Data**: a data browser for the project's users, documents and files.
- **Settings**: rename the project, **regenerate keys** (the old keys stop working and every user is signed out), or **delete** it (you type the name to confirm; all of its data is purged from OceanBase).

Each project has its **own secret**, so its own keys and its own users. A key or session
from one project is rejected by every other.

<details>
<summary><b>Console API</b>, for automating project management</summary>

Developer accounts live at `/platform/v1/auth/*` (the normal [auth API](#auth)), using the
anon key from `GET /api/bootstrap`. Then send the developer's access token as the bearer token:

| Method | Path | |
|---|---|---|
| `GET` | `/api/bootstrap` | the developer-auth anon key (public) |
| `GET` | `/api/projects` | your projects |
| `POST` | `/api/projects` | `{"name", "rules"?}` creates a project; the response includes its keys |
| `GET` | `/api/projects/{ref}` | a project with its keys, rules and CORS origins |
| `PATCH` | `/api/projects/{ref}` | `{"name"?, "rules"?, "cors_origins"?}` |
| `POST` | `/api/projects/{ref}/rotate-keys` | new keys; signs every project user out |
| `DELETE` | `/api/projects/{ref}` | delete the project and purge its data |

</details>

---

## JavaScript SDK

The SDK is served by the gateway at `/sdk/oceangate.js` (an ES module, no dependencies).

```js
import { createClient, OceanGateError } from "https://your-gateway/sdk/oceangate.js";
// Node / Deno / Bun: curl -o oceangate.js https://your-gateway/sdk/oceangate.js

const og = createClient(PROJECT_URL, ANON_KEY, {
  persistSession: true,   // keep the session in localStorage (browsers); default true
  autoRefresh: true,      // refresh the access token before it expires; default true
  // storage, storageKey, fetch, headers: optional overrides
});
```

### Auth

```js
const { user, session } = await og.auth.signUp({ email, password, metadata: { name: "Ada" } });
await og.auth.signIn({ email, password });
await og.auth.signOut();                       // this device
await og.auth.signOut({ scope: "global" });    // every device

await og.auth.getSession();       // { access_token, refresh_token, expires_at, user } | null
await og.auth.currentUser();      // the user from the stored session (no request)
await og.auth.getUser();          // the user, fetched from the server
await og.auth.updateUser({ metadata: { plan: "pro" } });
await og.auth.updateUser({ password: "new one", currentPassword: "old one" }); // signs other devices out

og.auth.onChange((event, session) => { /* INITIAL, SIGNED_IN, SIGNED_OUT, TOKEN_REFRESHED, USER_UPDATED */ });
```

Sessions stay in sync across browser tabs, and requests that fail with an expired token
are refreshed and retried automatically.

### Documents

```js
const todos = og.collection("todos");

const doc = await todos.insert({ title: "Buy milk", done: false });   // { id, owner, created_at, updated_at, data, version }
await todos.insert({ title: "Fixed id" }, { id: "my-id" });
await todos.get(doc.id);                                               // null if missing or not yours

await todos.update(doc.id, { done: true, tags: null });   // merge: null removes a field
await todos.replace(doc.id, { title: "Oat milk" });       // replace the data (creates it if missing)
await todos.update(doc.id, { done: false }, { version: doc.version });  // fails with 412 if changed since
await todos.delete(doc.id);

// One page, oldest first
const { items, next } = await todos.list({ where: { done: false }, limit: 20 });
await todos.list({ after: next });

// Every match, fetching pages as needed
for await (const d of todos.all({ where: { priority: { gte: 3 } } })) console.log(d.data);
```

**Filters** (`where`):

| `where` | matches |
|---|---|
| `{ done: false }` | `done` is `false` (booleans use `is`) |
| `{ title: "Milk" }` | equal (`eq`) |
| `{ priority: { gte: 3, lt: 10 } }` | `eq` `neq` `gt` `gte` `lt` `lte` |
| `{ title: { ilike: "*milk*" } }` | glob, `*` and `?` (`like` is case-sensitive) |
| `{ tag: ["home", "work"] }` | any of (`in`) |
| `{ due: null }` | missing or `null` |
| `{ "address.city": "Oslo" }` | nested fields |

### Realtime

```js
const sub = og.collection("todos").subscribe(
  ({ type, collection, doc }) => console.log(type, doc),   // type: insert | update | delete
  { onOpen: () => {}, onError: (e) => {} },
);
sub.close();

og.realtime.subscribe(["todos", "posts"], (change) => {});   // several collections at once
```

You only receive changes to documents you're allowed to read. The SDK reconnects with
backoff and a fresh token. Events are delivered at most once, so re-list after a reconnect
if you must not miss any.

### Storage

```js
const avatars = og.bucket("avatars");
const user = await og.auth.currentUser();

await avatars.upload(`${user.id}/me.png`, file);                    // File, Blob, ArrayBuffer, typed array or string
await avatars.upload(`${user.id}/me.png`, file, { upsert: false }); // create only: 409 if it exists
const blob = await avatars.download(`${user.id}/me.png`);          // or { as: "arrayBuffer" | "text" | "json" }
const { files, next } = await avatars.list({ prefix: `${user.id}/` });
await avatars.remove(`${user.id}/me.png`);

img.src = avatars.publicUrl(`${user.id}/me.png`);                   // public buckets: no key needed
img.src = await og.bucket("private").authenticatedUrl(path);        // private: URL carries the access token
```

### Server-side (service key)

```js
const admin = createClient(process.env.OCEANGATE_URL, process.env.OCEANGATE_SERVICE_KEY);

// Act as a user who sent you their access token: their rules apply
const mine = await admin.asUser(accessToken).collection("todos").list();

// Users
await admin.admin.users.list({ limit: 50 });
await admin.admin.users.create({ email, password });
await admin.admin.users.signOut(userId);   // revoke every session
await admin.admin.users.delete(userId);

// Raw key-value (the OceanBase API, confined to this project's namespace)
await admin.kv.put("settings/theme", { mode: "dark" }, { ttl: "1h" });
await admin.kv.get("settings/theme", { as: "json" });
await admin.kv.put("counter", "2", { ifVersion: "5" });   // compare-and-set
await admin.kv.scan({ prefix: "settings/" });
await admin.kv.batch([{ op: "get", key: "a" }, { op: "put", key: "b", value: "1" }]);
await admin.kv.txn({ ops: [{ op: "put", key: "{u1}a", value: "1" }, { op: "put", key: "{u1}b", value: "2" }] });
```

### Errors

Every failure throws an `OceanGateError` with `status` (the HTTP status, or `0` for network
errors), `code` (e.g. `invalid_credentials`, `conflict`, `not_signed_in`) and `message`.

```js
try { await todos.update(id, patch, { version }); }
catch (e) { if (e.code === "conflict") { /* reload and retry */ } }
```

---

## Access rules

Rules decide what the anon key and signed-in users may do. The service key ignores them.

```json
{
  "collections": {
    "todos": { "read": "owner",  "write": "owner" },
    "posts": { "read": "public", "create": "authenticated", "update": "owner", "delete": "owner" }
  },
  "buckets": {
    "avatars": { "read": "public", "write": "owner" },
    "private": { "read": "owner",  "write": "owner" }
  },
  "signup": true
}
```

| Level | Who | |
|---|---|---|
| `public` | anyone with the anon key | for **bucket reads**, anyone at all, so `<img src>` works without a key |
| `authenticated` | any signed-in user | |
| `owner` | the owner | **documents**: the user who created it. **Files**: paths starting with the user's id (`<uid>/photo.jpg`) |
| `service` | only the service key | |

- Each rule sets `read`, `create`, `update` and `delete`. `write` is shorthand for the last three.
- Collections and buckets that aren't listed are **service-only** (change that with a `"default"` rule).
- Someone else's owner-only document returns `404`, not `403`, so its existence isn't revealed.
- `"signup": false` closes public sign-up; create users with the service key instead.
- Unknown fields (typos like `"colections"`) and unknown levels are rejected.

---

## REST API

Any HTTP client works. Send the API key as `apikey: <key>` and a signed-in user's token as
`Authorization: Bearer <token>`. URLs that can't carry headers (`EventSource`, `<img>`) may
use `?access_token=` instead. In platform mode, every path below is relative to
`/p/<ref>`.

```bash
curl https://gateway/p/<ref>/v1/collections/todos?done=eq.false \
  -H "apikey: $ANON_KEY" -H "Authorization: Bearer $ACCESS_TOKEN"
```

### Auth

| Method | Path | Body / notes |
|---|---|---|
| `POST` | `/v1/auth/signup` | `{"email","password","metadata"?}` returns a session |
| `POST` | `/v1/auth/token` | `{"grant_type":"password","email","password"}` or `{"grant_type":"refresh_token","refresh_token"}` |
| `POST` | `/v1/auth/logout` | `{"refresh_token"?, "scope":"local" \| "global"}` |
| `GET` | `/v1/auth/user` | the signed-in user |
| `PATCH` | `/v1/auth/user` | `{"metadata"}` or `{"password","current_password"}` |

A session is `{access_token, token_type, expires_in, expires_at, refresh_token, user}`.
Refresh tokens are single-use: each refresh returns a new one.

### Documents

| Method | Path | |
|---|---|---|
| `POST` | `/v1/collections/{c}[?id=]` | insert (`201`) |
| `GET` | `/v1/collections/{c}?field=op.value&limit=&after=` | list, returning `{"items","next"}` |
| `GET` | `/v1/collections/{c}/{id}` | get (`ETag`; `If-None-Match` returns `304`) |
| `PUT` | `/v1/collections/{c}/{id}` | replace, or create (`201`) |
| `PATCH` | `/v1/collections/{c}/{id}` | JSON merge patch |
| `DELETE` | `/v1/collections/{c}/{id}` | `204` |

Writes accept `If-Match: "<version>"` and return `412` on a conflict. Filter operators are
`eq neq gt gte lt lte like ilike in is`, for example
`?done=is.false&priority=gte.3&tag=in.home,work&title=ilike.*milk*`.

### Storage

| Method | Path | |
|---|---|---|
| `PUT` | `/v1/storage/{bucket}/{path}` | upload or replace (the body is the file) |
| `POST` | `/v1/storage/{bucket}/{path}` | create only (`409` if it exists) |
| `GET` / `HEAD` | `/v1/storage/{bucket}/{path}[?download]` | download |
| `GET` | `/v1/storage/{bucket}?prefix=&limit=&after=` | list, returning `{"files","next"}` |
| `DELETE` | `/v1/storage/{bucket}/{path}` | |

### Realtime

`GET /v1/realtime?collections=todos,posts` is a Server-Sent Events stream. It sends a
`ready` event, then a `change` event for each `{type, collection, doc}`. The stream ends
when the access token expires or the session is revoked.

### Service key only

| Method | Path | |
|---|---|---|
| `GET` `PUT` `DELETE` | `/v1/kv/{key}` | raw key-value (`?ttl=`, `If-Match`, `If-None-Match: *`) |
| `GET` | `/v1/scan?prefix=&after=&limit=` | ordered prefix scan |
| `POST` | `/v1/batch`, `/v1/txn` | many ops in one round trip / atomic multi-key writes |
| `GET` `POST` | `/v1/admin/users` | list / create users |
| `GET` `DELETE` | `/v1/admin/users/{id}` | |
| `POST` | `/v1/admin/users/{id}/logout` | revoke all of a user's sessions |
| `GET` | `/v1/admin/config` | active rules and limits |
| `GET` | `/metrics` | Prometheus metrics |

### Health

`GET /health` returns `200` while the process is up. `GET /ready` returns `200` once OceanBase
is reachable, otherwise `503`.

### Errors

Errors are JSON: `{"error": "human-readable message", "code": "machine_code"}`.

| Status | Codes | Meaning |
|---|---|---|
| `400` | `bad_json`, `bad_filter`, `invalid_credentials`, `weak_password`, … | fix the request |
| `401` | `no_api_key`, `invalid_token`, `token_expired`, `not_signed_in` | refresh the token or sign in |
| `403` | `forbidden`, `signup_disabled` | the rules don't allow it |
| `404` | `not_found` | missing, or not yours |
| `409` / `412` | `exists` / `conflict` | someone else changed it; reload and retry |
| `413` | `too_large` | over the size limit |
| `429` | `rate_limited` | too many sign-in attempts (see `Retry-After`) |
| `503` | `unavailable` | the database is unreachable; retry (sessions stay valid) |

---

## Configuration

Every setting is a flag and an environment variable. Run `oceangate serve -h` or
`oceangate platform -h` for the full list.

| Variable | Default | |
|---|---|---|
| `OCEANGATE_SECRET` or `OCEANGATE_SECRET_FILE` | (required) | at least 32 characters (`oceangate secret` makes one) |
| `OCEANBASE_URLS` | (required) | comma-separated node URLs; reads fail over, writes are never sent twice |
| `OCEANBASE_TOKEN` | | OceanBase bearer token |
| `OCEANBASE_CA_FILE` | | CA bundle for `https://` nodes |
| `OCEANBASE_TIMEOUT` | `10s` | per-request timeout to OceanBase |
| `OCEANGATE_ADDR` | `:8080` | listen address |
| `OCEANGATE_TLS_CERT`, `OCEANGATE_TLS_KEY` | | serve HTTPS directly |
| `OCEANGATE_TRUST_PROXY` | `false` | take client IPs from `X-Forwarded-For` |
| `OCEANGATE_ACCESS_TTL` | `1h` | access token lifetime |
| `OCEANGATE_REFRESH_TTL` | `720h` | refresh token lifetime |
| `OCEANGATE_AUTH_RATE` | `30` | sign-in/sign-up attempts per IP per minute (negative disables) |
| `OCEANGATE_MAX_DOC_BYTES` | `1048576` | largest JSON document |
| `OCEANGATE_MAX_FILE_BYTES` | `16777216` | largest file |
| `OCEANGATE_LOG_LEVEL`, `OCEANGATE_LOG_FORMAT` | `info`, `json` | `debug`/`info`/`warn`/`error`; `json`/`text` |
| **platform only** | | |
| `OCEANGATE_MAX_PROJECTS` | `10` | projects per developer account |
| `OCEANGATE_DEV_SIGNUP` | `true` | whether anyone may create a developer account |
| **serve only** | | |
| `OCEANGATE_RULES` | | rules file; without it, everything needs the service key |
| `OCEANGATE_CORS_ORIGINS` | | allowed browser origins, comma-separated, or `*` |
| `OCEANGATE_PREFIX` | `og/` | key namespace in OceanBase |

---

## Deploying

### Docker

```bash
docker build -t oceangate .
docker run -d -p 8080:8080 \
  -e OCEANGATE_SECRET_FILE=/run/secrets/oceangate \
  -v ./secret:/run/secrets/oceangate:ro \
  -e OCEANBASE_URLS=http://oceanbase:7070 -e OCEANBASE_TOKEN=... \
  oceangate platform          # or: serve
```

The image is distroless, runs as non-root, and has a `HEALTHCHECK` (`oceangate health`).

### Checklist

- **TLS**: terminate it at a proxy, or set `OCEANGATE_TLS_CERT`/`OCEANGATE_TLS_KEY`. Set `OCEANGATE_TRUST_PROXY=true` only behind a proxy that sets `X-Forwarded-For`, or rate limits can be bypassed.
- **Probes**: use `/health` for liveness and `/ready` for readiness.
- **Proxies**: don't buffer `/v1/realtime` (nginx: the gateway sends `X-Accel-Buffering: no`), and allow long-lived responses.
- **Shutdown**: on `SIGTERM` the gateway ends realtime streams and drains requests for up to 25 s.
- **Timeouts**: 10 s to read headers, 2 min for request bodies and responses (realtime streams are exempt).
- **Scaling out**: the gateway is stateless apart from realtime, so you can run several instances. In platform mode, each instance picks up project changes (rules, keys, deletion) within 5 s.
- **Metrics**: `/metrics` needs the service key, so configure Prometheus with it as a bearer token.

---

## Security model

- **Secrets.** `OCEANGATE_SECRET` signs every token. In platform mode it also encrypts each project's own secret (AES-256-GCM). **Rotating it signs everyone out and, in platform mode, makes existing projects unreadable.** Keep it in a secret manager and back it up.
- **Keys.** Tokens are HS256 JWTs. The gateway accepts only its own exact header (no `alg: none` or algorithm switching) and checks issuer, role and expiry. The anon and service keys don't expire; regenerate them (console) or rotate the secret (serve mode) to revoke them.
- **Sessions.** Access tokens last 1 hour. Refresh tokens are random 256-bit values, stored only as SHA-256 hashes, single-use, and expire. Signing out everywhere, changing a password, deleting a user or rotating keys revokes existing access tokens within 15 s on every instance (immediately on the instance that made the change).
- **Passwords.** PBKDF2-SHA256 with 600,000 iterations and a 16-byte salt. Sign-in takes the same time whether or not the account exists, and attempts are rate-limited per IP.
- **Isolation.** Each project has its own secret, users and OceanBase namespace. Keys, user tokens and developer tokens can't be used across projects or against the console. A project's raw key-value access is confined to `p/<ref>/kv/`.
- **Uploads.** Files are served with `Content-Security-Policy: sandbox` and `X-Content-Type-Options: nosniff`, so an uploaded HTML or SVG file can't run script on the gateway's origin.
- **Inputs.** Ids, keys and paths with `.`, `..` or empty segments are rejected. Bodies are size-limited, and the gateway never follows redirects from OceanBase.

---

## Limitations

- **Realtime is per instance.** Subscribers see changes made through the instance they're connected to. With several instances, use sticky sessions or a single instance for realtime traffic.
- **No email verification, password reset or OAuth sign-in yet.**
- **Filtering happens in the gateway**, not in an index. A list request examines at most 5,000 stored documents before returning a `next` cursor to continue from.
- **Files are stored as single OceanBase values**, so they're limited to 16 MB by default (OceanBase's value limit).

---

## Development

```bash
go test -race ./...     # unit tests, against an in-memory fake OceanBase
scripts/e2e.sh          # real OceanBase (../oceanbase): every SDK call, in serve and platform mode
scripts/ui-test.sh      # headless browser through the console (needs playwright-core and Chrome);
                        # also regenerates the screenshots in docs/images (SHOTS=docs/images)
```

```
cmd/oceangate/        CLI: serve, platform, secret, keys, health
internal/gate/        the gateway: auth, rules, documents, storage, realtime, kv
internal/platform/    multi-project mode and the console API
internal/ob/          OceanBase HTTP client with node failover
internal/obtest/      in-memory fake OceanBase for tests
web/sdk/              JavaScript SDK
web/console/          developer console
web/admin/            data browser
examples/             rules.json and the end-to-end SDK test
scripts/              e2e and browser tests
```
