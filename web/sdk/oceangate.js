// OceanGate JavaScript client. One file, no dependencies; runs in browsers
// (as an ES module) and in Node.js 18+, Deno and
// Bun, anywhere `fetch` exists.
//
//   import { createClient } from "https://your-gateway/sdk/oceangate.js";
//   const og = createClient("https://your-gateway", ANON_KEY);
//   await og.auth.signIn({ email, password });
//   const todo = await og.collection("todos").insert({ title: "Milk" });

const VERSION = "1.0.0";
const isBrowser = typeof window !== "undefined" && typeof window.document !== "undefined";

/** Thrown for every failed request. `status` is the HTTP status (0 for network errors). */
class OceanGateError extends Error {
  constructor(status, code, message, body) {
    super(message);
    this.name = "OceanGateError";
    this.status = status;
    this.code = code;
    this.body = body;
  }
}

function memoryStorage() {
  const m = new Map();
  return {
    getItem: (k) => (m.has(k) ? m.get(k) : null),
    setItem: (k, v) => void m.set(k, v),
    removeItem: (k) => void m.delete(k),
  };
}

function defaultStorage() {
  try {
    if (isBrowser && window.localStorage) {
      const t = "__oceangate_test__";
      window.localStorage.setItem(t, t);
      window.localStorage.removeItem(t);
      return window.localStorage;
    }
  } catch (_) {
    /* private mode, disabled storage */
  }
  return memoryStorage();
}

function enc(s) {
  return String(s).split("/").map(encodeURIComponent).join("/");
}

function query(params) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params || {})) {
    if (v === undefined || v === null || v === "") continue;
    q.append(k, String(v));
  }
  const s = q.toString();
  return s ? "?" + s : "";
}

// where: { done: false, priority: { gte: 3 }, tag: { in: ["a", "b"] }, due: null }
const OPS = ["eq", "neq", "gt", "gte", "lt", "lte", "like", "ilike", "in", "is"];
function filterParams(where) {
  const out = [];
  const lit = (v) => (v === null ? "null" : String(v));
  for (const [field, cond] of Object.entries(where || {})) {
    if (cond === null) {
      out.push([field, "is.null"]);
    } else if (typeof cond === "object" && !Array.isArray(cond)) {
      for (const [op, v] of Object.entries(cond)) {
        if (!OPS.includes(op)) throw new OceanGateError(0, "bad_filter", `unknown filter operator "${op}" on ${field}`);
        out.push([field, `${op}.${op === "in" ? [].concat(v).map(lit).join(",") : lit(v)}`]);
      }
    } else if (Array.isArray(cond)) {
      out.push([field, `in.${cond.map(lit).join(",")}`]);
    } else if (typeof cond === "boolean") {
      out.push([field, `is.${cond}`]);
    } else {
      out.push([field, `eq.${lit(cond)}`]);
    }
  }
  return out;
}

class OceanGateClient {
  /**
   * @param {string} url  gateway base URL, e.g. "https://db.example.com"
   * @param {string} key  the anon key (browsers) or service key (servers only!)
   */
  constructor(url, key, options = {}) {
    if (!url) throw new Error("oceangate: url is required");
    if (!key) throw new Error("oceangate: an API key is required");
    this.url = String(url).replace(/\/+$/, "");
    this.key = key;
    this.options = options;
    const f = options.fetch || globalThis.fetch;
    if (!f) throw new Error("oceangate: no fetch available; pass options.fetch");
    this._fetch = (...a) => f.apply(globalThis, a);
    this._headers = options.headers || {};
    this.auth = new Auth(this, options);
    this.storage = new StorageApi(this);
    this.kv = new KV(this);
    this.admin = new Admin(this);
    this.realtime = new Realtime(this);
  }

  /** A document collection. */
  collection(name) {
    return new Collection(this, name);
  }

  /** Shorthand for storage.bucket(name). */
  bucket(name) {
    return this.storage.bucket(name);
  }

  /**
   * A client that acts as one user, given their access token: for servers
   * that receive a user's token from a browser and act on their behalf.
   */
  asUser(accessToken) {
    const c = new OceanGateClient(this.url, this.key, { ...this.options, persistSession: false, autoRefresh: false });
    c.auth._fixedToken = accessToken;
    return c;
  }

  async _token() {
    if (this.auth._fixedToken) return this.auth._fixedToken;
    const s = await this.auth._fresh();
    return s ? s.access_token : this.key;
  }

  /** Low-level request. Returns the Response for `raw`, else parsed JSON (or null). */
  async request(method, path, { body, headers = {}, raw = false, signal, retry = true } = {}) {
    const token = await this._token();
    const h = { apikey: this.key, Authorization: `Bearer ${token}`, "X-Client-Info": `oceangate-js/${VERSION}`, ...this._headers, ...headers };
    let payload = body;
    if (body !== undefined && body !== null && !(typeof body === "string") && !isBinary(body)) {
      payload = JSON.stringify(body);
      if (!h["Content-Type"]) h["Content-Type"] = "application/json";
    }
    let res;
    try {
      res = await this._fetch(this.url + path, { method, headers: h, body: payload, signal });
    } catch (e) {
      if (e && e.name === "AbortError") throw e;
      throw new OceanGateError(0, "network_error", `cannot reach ${this.url}: ${e && e.message}`);
    }
    if (res.status === 401 && retry && token !== this.key && !this.auth._fixedToken) {
      const b = await res.clone().json().catch(() => ({}));
      if (b.code === "token_expired" || b.code === "invalid_token") {
        const s = await this.auth.refresh().catch(() => null);
        if (s) return this.request(method, path, { body, headers, raw, signal, retry: false });
      }
    }
    if (!res.ok && res.status !== 304) {
      const text = await res.text().catch(() => "");
      let b = {};
      try {
        b = JSON.parse(text);
      } catch (_) {
        b = { error: text };
      }
      throw new OceanGateError(res.status, b.code || "http_" + res.status, b.error || res.statusText || "request failed", b);
    }
    if (raw) return res;
    if (res.status === 204 || res.status === 304) return null;
    const ct = res.headers.get("content-type") || "";
    return ct.includes("application/json") ? res.json() : res.text();
  }
}

function isBinary(b) {
  return (
    (typeof Blob !== "undefined" && b instanceof Blob) ||
    (typeof ArrayBuffer !== "undefined" && (b instanceof ArrayBuffer || ArrayBuffer.isView(b))) ||
    (typeof FormData !== "undefined" && b instanceof FormData) ||
    (typeof ReadableStream !== "undefined" && b instanceof ReadableStream) ||
    (typeof URLSearchParams !== "undefined" && b instanceof URLSearchParams)
  );
}

// ---------------------------------------------------------------- auth

class Auth {
  constructor(client, options) {
    this.c = client;
    this.persist = options.persistSession !== false;
    this.store = options.storage || (this.persist ? defaultStorage() : memoryStorage());
    this.storageKey = options.storageKey || "oceangate.session." + client.url.replace(/^https?:\/\//, "");
    this.autoRefresh = options.autoRefresh !== false;
    this.listeners = new Set();
    this._session = null;
    this._loaded = null;
    this._refreshing = null;
    this._timer = null;
    if (isBrowser && this.persist && typeof window.addEventListener === "function") {
      // Keep tabs in sync: signing in or out in one tab applies to all.
      window.addEventListener("storage", (e) => {
        if (e.key !== this.storageKey) return;
        const s = e.newValue ? safeParse(e.newValue) : null;
        this._session = s;
        this._schedule();
        this._emit(s ? "TOKEN_REFRESHED" : "SIGNED_OUT", s);
      });
    }
  }

  async _load() {
    if (!this._loaded) {
      this._loaded = (async () => {
        const raw = await this.store.getItem(this.storageKey);
        this._session = raw ? safeParse(raw) : null;
        this._schedule();
      })();
    }
    return this._loaded;
  }

  /** The current session ({access_token, refresh_token, expires_at, user}) or null. */
  async getSession() {
    await this._load();
    return this._session;
  }

  /** The signed-in user from the stored session, or null (no request). */
  async currentUser() {
    const s = await this.getSession();
    return s ? s.user : null;
  }

  async _fresh() {
    await this._load();
    const s = this._session;
    if (!s) return null;
    if (s.expires_at * 1000 - Date.now() < 30_000) {
      try {
        return await this.refresh();
      } catch (e) {
        if (e.status === 0) return s; // offline: let the request fail on its own
        return null;
      }
    }
    return s;
  }

  async _set(session, event) {
    this._session = session;
    if (session) await this.store.setItem(this.storageKey, JSON.stringify(session));
    else await this.store.removeItem(this.storageKey);
    this._schedule();
    if (event) this._emit(event, session);
  }

  _schedule() {
    if (this._timer) clearTimeout(this._timer);
    this._timer = null;
    const s = this._session;
    if (!this.autoRefresh || !s) return;
    const ms = Math.max(5_000, s.expires_at * 1000 - Date.now() - 60_000);
    this._timer = setTimeout(() => this.refresh().catch(() => {}), ms);
    if (this._timer && typeof this._timer.unref === "function") this._timer.unref(); // don't keep Node alive
  }

  _emit(event, session) {
    for (const cb of this.listeners) {
      try {
        cb(event, session);
      } catch (e) {
        console.error("oceangate: auth listener failed", e);
      }
    }
  }

  /**
   * Listen for SIGNED_IN, SIGNED_OUT, TOKEN_REFRESHED and USER_UPDATED.
   * Returns a function that removes the listener.
   */
  onChange(cb) {
    this.listeners.add(cb);
    this.getSession().then((s) => cb("INITIAL", s));
    return () => this.listeners.delete(cb);
  }

  async _call(path, body) {
    return this.c.request("POST", "/v1/auth/" + path, { body, headers: { Authorization: `Bearer ${this.c.key}` }, retry: false });
  }

  /** Create an account and sign in. */
  async signUp({ email, password, metadata } = {}) {
    const s = await this._call("signup", { email, password, metadata });
    await this._set(s, "SIGNED_IN");
    return { user: s.user, session: s };
  }

  /** Sign in with email and password. */
  async signIn({ email, password } = {}) {
    const s = await this._call("token", { grant_type: "password", email, password });
    await this._set(s, "SIGNED_IN");
    return { user: s.user, session: s };
  }

  /** Exchange the refresh token for a new session (done automatically). */
  async refresh() {
    if (this._refreshing) return this._refreshing;
    this._refreshing = (async () => {
      await this._load();
      const cur = this._session;
      if (!cur) throw new OceanGateError(401, "not_signed_in", "no session to refresh");
      try {
        const s = await this._call("token", { grant_type: "refresh_token", refresh_token: cur.refresh_token });
        await this._set(s, "TOKEN_REFRESHED");
        return s;
      } catch (e) {
        if (e.status === 401) {
          // Another tab may have rotated it first: adopt theirs if so.
          const raw = await this.store.getItem(this.storageKey);
          const other = raw ? safeParse(raw) : null;
          if (other && other.refresh_token !== cur.refresh_token) {
            this._session = other;
            this._schedule();
            return other;
          }
          await this._set(null, "SIGNED_OUT");
        }
        throw e;
      }
    })().finally(() => (this._refreshing = null));
    return this._refreshing;
  }

  /** Sign out. scope "global" signs out every device. */
  async signOut({ scope = "local" } = {}) {
    await this._load();
    const s = this._session;
    if (s) {
      try {
        await this.c.request("POST", "/v1/auth/logout", {
          body: { refresh_token: s.refresh_token, scope },
          headers: { Authorization: `Bearer ${scope === "global" ? s.access_token : this.c.key}` },
          retry: false,
        });
      } catch (e) {
        if (scope === "global") throw e;
      }
    }
    await this._set(null, "SIGNED_OUT");
  }

  /** Fetch the signed-in user from the server. */
  async getUser() {
    return this.c.request("GET", "/v1/auth/user");
  }

  /** Change metadata, or the password (needs currentPassword; signs out other devices). */
  async updateUser({ password, currentPassword, metadata } = {}) {
    const body = {};
    if (password !== undefined) {
      body.password = password;
      body.current_password = currentPassword;
    }
    if (metadata !== undefined) body.metadata = metadata;
    const r = await this.c.request("PATCH", "/v1/auth/user", { body });
    if (r.session) await this._set(r.session, "USER_UPDATED");
    else if (this._session) await this._set({ ...this._session, user: r.user }, "USER_UPDATED");
    return r.user;
  }

  /** Use a session obtained elsewhere (e.g. passed from a server). */
  async setSession(session) {
    await this._load();
    await this._set(session, "SIGNED_IN");
  }
}

function safeParse(s) {
  try {
    return JSON.parse(s);
  } catch (_) {
    return null;
  }
}

// ---------------------------------------------------------------- documents

class Collection {
  constructor(client, name) {
    this.c = client;
    this.name = name;
    this.base = "/v1/collections/" + encodeURIComponent(name);
  }

  /** Insert a document; returns it with id, owner, timestamps and version. */
  insert(data, { id } = {}) {
    return this.c.request("POST", this.base + query({ id }), { body: data });
  }

  /** Get a document by id, or null if it does not exist (or isn't yours). */
  async get(id) {
    try {
      return await this.c.request("GET", `${this.base}/${encodeURIComponent(id)}`);
    } catch (e) {
      if (e.status === 404) return null;
      throw e;
    }
  }

  /**
   * One page of documents, oldest first: { items, next }.
   * where: { done: false, priority: { gte: 3 }, tag: ["a", "b"], title: { like: "*milk*" } }
   */
  list({ where, limit, after } = {}) {
    const q = new URLSearchParams();
    if (limit) q.set("limit", String(limit));
    if (after) q.set("after", after);
    for (const [k, v] of filterParams(where)) q.append(k, v);
    const s = q.toString();
    return this.c.request("GET", this.base + (s ? "?" + s : ""));
  }

  /** Every matching document, fetching pages as needed: for await (const d of col.all()) */
  async *all({ where, pageSize = 200 } = {}) {
    let after;
    do {
      const page = await this.list({ where, limit: pageSize, after });
      for (const d of page.items) yield d;
      after = page.next;
    } while (after);
  }

  /** Merge fields into a document (null removes a field). Pass version to fail on concurrent edits. */
  update(id, patch, { version } = {}) {
    return this.c.request("PATCH", `${this.base}/${encodeURIComponent(id)}`, { body: patch, headers: version ? { "If-Match": `"${version}"` } : {} });
  }

  /** Replace a document's data, creating it if it does not exist. */
  replace(id, data, { version } = {}) {
    return this.c.request("PUT", `${this.base}/${encodeURIComponent(id)}`, { body: data, headers: version ? { "If-Match": `"${version}"` } : {} });
  }

  /** Delete a document. */
  async delete(id, { version } = {}) {
    await this.c.request("DELETE", `${this.base}/${encodeURIComponent(id)}`, { headers: version ? { "If-Match": `"${version}"` } : {} });
  }

  /** Live changes: cb({ type: "insert"|"update"|"delete", collection, doc }). Returns { close() }. */
  subscribe(cb, opts) {
    return this.c.realtime.subscribe([this.name], cb, opts);
  }
}

// ---------------------------------------------------------------- realtime

class Realtime {
  constructor(client) {
    this.c = client;
  }

  /**
   * Stream changes in the given collections. Reconnects automatically with
   * backoff (and a fresh token). Returns { close() }.
   */
  subscribe(collections, cb, { onError, onOpen } = {}) {
    const ctl = { closed: false, abort: null };
    const run = async () => {
      let delay = 1000;
      while (!ctl.closed) {
        const ac = new AbortController();
        ctl.abort = ac;
        try {
          const res = await this.c.request("GET", "/v1/realtime" + query({ collections: [].concat(collections).join(",") }), {
            raw: true,
            signal: ac.signal,
            headers: { Accept: "text/event-stream" },
          });
          delay = 1000;
          await readSSE(res, (event, data) => {
            if (event === "ready") onOpen && onOpen();
            else if (event === "change") cb(JSON.parse(data));
          });
        } catch (e) {
          if (ctl.closed) return;
          if (onError) onError(e);
          if (e.status && e.status !== 401 && e.status < 500 && e.status !== 429) return; // permanent
        }
        if (ctl.closed) return;
        await new Promise((r) => {
          const t = setTimeout(r, delay);
          if (t && t.unref) t.unref();
        });
        delay = Math.min(delay * 2, 30_000);
      }
    };
    run();
    return {
      close() {
        ctl.closed = true;
        if (ctl.abort) ctl.abort.abort();
      },
    };
  }
}

async function readSSE(res, onEvent) {
  const reader = res.body.getReader();
  const dec = new TextDecoder();
  let buf = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) return;
    buf += dec.decode(value, { stream: true });
    let i;
    while ((i = buf.indexOf("\n\n")) >= 0) {
      const block = buf.slice(0, i);
      buf = buf.slice(i + 2);
      let event = "message";
      const data = [];
      for (const line of block.split("\n")) {
        if (line.startsWith(":")) continue;
        const j = line.indexOf(":");
        const field = j < 0 ? line : line.slice(0, j);
        const val = j < 0 ? "" : line.slice(j + 1).replace(/^ /, "");
        if (field === "event") event = val;
        else if (field === "data") data.push(val);
      }
      if (data.length) onEvent(event, data.join("\n"));
    }
  }
}

// ---------------------------------------------------------------- storage

class StorageApi {
  constructor(client) {
    this.c = client;
  }
  bucket(name) {
    return new Bucket(this.c, name);
  }
}

class Bucket {
  constructor(client, name) {
    this.c = client;
    this.name = name;
    this.base = "/v1/storage/" + encodeURIComponent(name);
  }

  /** Upload (or with upsert:false, create only). body: Blob, File, ArrayBuffer, typed array or string. */
  upload(path, body, { contentType, upsert = true } = {}) {
    const headers = {};
    const ct = contentType || (typeof Blob !== "undefined" && body instanceof Blob && body.type) || (typeof body === "string" ? "text/plain; charset=utf-8" : "");
    if (ct) headers["Content-Type"] = ct;
    return this.c.request(upsert ? "PUT" : "POST", `${this.base}/${enc(path)}`, { body, headers });
  }

  /** Download a file: as "blob" (default), "arrayBuffer", "text" or "json". */
  async download(path, { as = "blob" } = {}) {
    const res = await this.c.request("GET", `${this.base}/${enc(path)}`, { raw: true });
    return res[as]();
  }

  /** List files: { files: [{path, size, content_type, owner, updated_at}], next }. */
  list({ prefix, limit, after } = {}) {
    return this.c.request("GET", this.base + query({ prefix, limit, after }));
  }

  async remove(path) {
    await this.c.request("DELETE", `${this.base}/${enc(path)}`);
  }

  /** URL of a file in a public bucket, usable in <img src>. */
  publicUrl(path) {
    return `${this.c.url}${this.base}/${enc(path)}`;
  }

  /** URL of a private file, carrying the current access token (valid until it expires). */
  async authenticatedUrl(path, { download = false } = {}) {
    const t = await this.c._token();
    return `${this.c.url}${this.base}/${enc(path)}${query({ access_token: t, download: download ? "1" : "" })}`;
  }
}

// ---------------------------------------------------------------- raw key-value (service key)

class KV {
  constructor(client) {
    this.c = client;
  }

  /** Value as text (or "json" / "arrayBuffer" / "blob"), or null if missing. */
  async get(key, { as = "text", consistency } = {}) {
    try {
      const res = await this.c.request("GET", "/v1/kv/" + enc(key) + query({ consistency }), { raw: true });
      return res[as]();
    } catch (e) {
      if (e.status === 404) return null;
      throw e;
    }
  }

  /** Write a value; returns { key, version }. Objects are stored as JSON. */
  put(key, value, { ttl, contentType, ifVersion, ifAbsent } = {}) {
    const headers = {};
    let body = value;
    if (value !== null && typeof value === "object" && !isBinary(value)) {
      body = JSON.stringify(value);
      headers["Content-Type"] = "application/json";
    }
    if (contentType) headers["Content-Type"] = contentType;
    if (ifVersion) headers["If-Match"] = `"${BigInt(ifVersion).toString(16)}"`;
    if (ifAbsent) headers["If-None-Match"] = "*";
    return this.c.request("PUT", "/v1/kv/" + enc(key) + query({ ttl }), { body: body ?? "", headers });
  }

  async delete(key, { ifVersion } = {}) {
    const headers = ifVersion ? { "If-Match": `"${BigInt(ifVersion).toString(16)}"` } : {};
    await this.c.request("DELETE", "/v1/kv/" + enc(key), { headers });
  }

  /** { items: [{key, value, version}], next } in key order. */
  scan({ prefix, after, limit } = {}) {
    return this.c.request("GET", "/v1/scan" + query({ prefix, after, limit }));
  }

  /** Many independent ops in one round trip (OceanBase /v1/batch). */
  batch(ops, { consistency } = {}) {
    return this.c.request("POST", "/v1/batch", { body: { ops, consistency } });
  }

  /** Atomic multi-key write for keys sharing a {hash tag} (OceanBase /v1/txn). */
  txn({ checks = [], ops }) {
    return this.c.request("POST", "/v1/txn", { body: { checks, ops } });
  }
}

// ---------------------------------------------------------------- admin (service key)

class Admin {
  constructor(client) {
    this.c = client;
    const r = (m, p, o) => client.request(m, p, o);
    this.users = {
      list: ({ limit, after } = {}) => r("GET", "/v1/admin/users" + query({ limit, after })),
      get: (id) => r("GET", "/v1/admin/users/" + encodeURIComponent(id)),
      create: ({ email, password, metadata }) => r("POST", "/v1/admin/users", { body: { email, password, metadata } }),
      delete: (id) => r("DELETE", "/v1/admin/users/" + encodeURIComponent(id)),
      signOut: (id) => r("POST", `/v1/admin/users/${encodeURIComponent(id)}/logout`),
    };
  }
  config() {
    return this.c.request("GET", "/v1/admin/config");
  }
}

/** Create a client. */
function createClient(url, key, options) {
  return new OceanGateClient(url, key, options);
}

export { createClient, OceanGateClient, OceanGateError, VERSION };
