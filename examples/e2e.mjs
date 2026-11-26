// End-to-end check of every SDK call against a running gateway + OceanBase.
//
//   OCEANGATE_URL=http://127.0.0.1:8080 ANON_KEY=... SERVICE_KEY=... node examples/e2e.mjs
//
// Expects the rules in examples/rules.json. scripts/e2e.sh starts everything.
import { createClient, OceanGateError } from "../web/sdk/oceangate.js";

const URL_ = process.env.OCEANGATE_URL || "http://127.0.0.1:8080";
const anon = process.env.ANON_KEY;
const service = process.env.SERVICE_KEY;
if (!anon || !service) throw new Error("set ANON_KEY and SERVICE_KEY");

let passed = 0;
const failures = [];
async function check(name, fn) {
  try {
    await fn();
    passed++;
    console.log("  ok  ", name);
  } catch (e) {
    failures.push(name);
    console.log("  FAIL", name, "\n       ", e && (e.stack || e.message || e));
  }
}
function assert(cond, msg) {
  if (!cond) throw new Error("assertion failed: " + msg);
}
async function rejects(p, status, code) {
  try {
    await p;
  } catch (e) {
    assert(e instanceof OceanGateError, "OceanGateError, got " + e);
    assert(e.status === status, `status ${e.status} (${e.code}: ${e.message}), want ${status}`);
    if (code) assert(e.code === code, `code ${e.code}, want ${code}`);
    return e;
  }
  throw new Error(`expected HTTP ${status}, but it succeeded`);
}

const run = Date.now().toString(36);
const emailA = `ada+${run}@example.com`;
const emailB = `bob+${run}@example.com`;
const pw = "correct horse battery";

const a = createClient(URL_, anon, { persistSession: false });
const b = createClient(URL_, anon, { persistSession: false });
const admin = createClient(URL_, service);
const nobody = createClient(URL_, anon, { persistSession: false });

let ua, ub;

console.log(`OceanGate e2e against ${URL_}\n`);
console.log("health");
await check("GET /health and /ready", async () => {
  assert((await fetch(URL_ + "/health")).ok, "health");
  const r = await fetch(URL_ + "/ready");
  assert(r.ok, "ready: " + r.status + " (is OceanBase up?)");
});
await check("SDK and admin page are served", async () => {
  const sdk = await fetch(URL_ + "/sdk/oceangate.js");
  assert(sdk.ok && (await sdk.text()).includes("createClient"), "sdk");
  assert((await fetch(URL_ + "/admin/")).ok, "admin");
});

console.log("\nauth");
await check("signUp", async () => {
  const events = [];
  a.auth.onChange((ev) => events.push(ev));
  const { user, session } = await a.auth.signUp({ email: emailA, password: pw, metadata: { name: "Ada" } });
  ua = user;
  assert(user.email === emailA && user.metadata.name === "Ada", "user");
  assert(session.access_token && session.refresh_token, "session");
  assert(events.includes("SIGNED_IN"), "SIGNED_IN event: " + events);
});
await check("duplicate signUp is 409", () => rejects(nobody.auth.signUp({ email: emailA, password: pw }), 409, "user_exists"));
await check("weak password is 400", () => rejects(nobody.auth.signUp({ email: "x" + emailA, password: "short" }), 400, "weak_password"));
await check("wrong password is 400", () => rejects(b.auth.signIn({ email: emailA, password: "nope nope nope" }), 400, "invalid_credentials"));
await check("signUp + signIn second user", async () => {
  await b.auth.signUp({ email: emailB, password: pw });
  await b.auth.signOut();
  const { user } = await b.auth.signIn({ email: emailB, password: pw });
  ub = user;
  assert(ub.id && ub.id !== ua.id, "distinct users");
});
await check("getUser / currentUser", async () => {
  const u = await a.auth.getUser();
  assert(u.id === ua.id && !("password_hash" in u), "server user");
  assert((await a.auth.currentUser()).id === ua.id, "cached user");
});
await check("updateUser metadata", async () => {
  const u = await a.auth.updateUser({ metadata: { name: "Ada L." } });
  assert(u.metadata.name === "Ada L.", "metadata");
});
await check("refresh rotates tokens", async () => {
  const before = await a.auth.getSession();
  const s = await a.auth.refresh();
  assert(s.refresh_token !== before.refresh_token, "new refresh token");
  const r = await fetch(URL_ + "/v1/auth/token", {
    method: "POST",
    headers: { apikey: anon, "Content-Type": "application/json" },
    body: JSON.stringify({ grant_type: "refresh_token", refresh_token: before.refresh_token }),
  });
  assert(r.status === 401, "old refresh token reuse: " + r.status);
});

console.log("\ndocuments");
const todos = () => a.collection("todos");
let t1;
await check("insert", async () => {
  t1 = await todos().insert({ title: "Buy milk", done: false, priority: 3, tags: ["home"] });
  assert(t1.id && t1.owner === ua.id && t1.version, "doc fields");
  await todos().insert({ title: "Ship release", done: false, priority: 5 });
  await todos().insert({ title: "Water plants", done: true, priority: 1 });
  await todos().insert({ title: "custom id" }, { id: "my-todo-" + run });
});
await check("insert with an existing id is 409", () => rejects(todos().insert({}, { id: "my-todo-" + run }), 409));
await check("get", async () => {
  const d = await todos().get(t1.id);
  assert(d.data.title === "Buy milk", "data");
  assert((await todos().get("missing-" + run)) === null, "missing → null");
});
await check("list with filters", async () => {
  const open = await todos().list({ where: { done: false } });
  assert(open.items.length === 2, "done=false (a doc without the field does not match): " + open.items.length);
  const hi = await todos().list({ where: { priority: { gte: 3 } } });
  assert(hi.items.length === 2, "priority>=3: " + hi.items.length);
  const like = await todos().list({ where: { title: { ilike: "*MILK*" } } });
  assert(like.items.length === 1, "ilike");
  const inl = await todos().list({ where: { priority: [1, 5] } });
  assert(inl.items.length === 2, "in");
  const nul = await todos().list({ where: { priority: null } });
  assert(nul.items.length === 1, "is null: " + nul.items.length);
});
await check("paging with all()", async () => {
  const seen = [];
  for await (const d of todos().all({ pageSize: 1 })) seen.push(d.id);
  assert(seen.length === 4 && new Set(seen).size === 4, "4 unique docs: " + seen.length);
});
await check("update (merge patch) and replace", async () => {
  const u = await todos().update(t1.id, { done: true, tags: null });
  assert(u.data.done === true && !("tags" in u.data) && u.data.title === "Buy milk", "patched");
  const r = await todos().replace(t1.id, { title: "Buy oat milk" });
  assert(JSON.stringify(r.data) === '{"title":"Buy oat milk"}', "replaced");
  t1 = r;
});
await check("stale version is 412", async () => {
  await rejects(todos().update(t1.id, { x: 1 }, { version: "1" }), 412, "conflict");
  const ok = await todos().update(t1.id, { x: 1 }, { version: t1.version });
  assert(ok.data.x === 1, "matching version applies");
});
await check("owner rules: others can't see or touch", async () => {
  assert((await b.collection("todos").get(t1.id)) === null, "hidden from b");
  assert((await b.collection("todos").list()).items.length === 0, "b lists none");
  await rejects(b.collection("todos").update(t1.id, { hacked: true }), 404);
  await rejects(b.collection("todos").delete(t1.id), 404);
  await rejects(nobody.collection("todos").insert({ x: 1 }), 401, "not_signed_in");
});
await check("public collection: anyone reads, owner edits", async () => {
  const p = await a.collection("posts").insert({ title: "Hello world" });
  const seen = await nobody.collection("posts").get(p.id);
  assert(seen && seen.data.title === "Hello world", "anon can read");
  await rejects(b.collection("posts").update(p.id, { title: "pwned" }), 403);
  await a.collection("posts").delete(p.id);
});
await check("unlisted collection needs the service key", async () => {
  await rejects(a.collection("secrets").list(), 403);
  const d = await admin.collection("secrets").insert({ k: "v" });
  assert((await admin.collection("secrets").get(d.id)).data.k === "v", "service read");
  await admin.collection("secrets").delete(d.id);
});
await check("delete", async () => {
  await todos().delete("my-todo-" + run);
  assert((await todos().get("my-todo-" + run)) === null, "gone");
});

console.log("\nrealtime");
await check("subscribe receives own changes only", async () => {
  const got = [];
  let open;
  const opened = new Promise((r) => (open = r));
  const sub = todos().subscribe((ev) => got.push(ev), { onOpen: open, onError: (e) => got.push({ error: e.message }) });
  await Promise.race([opened, new Promise((_, rej) => setTimeout(() => rej(new Error("stream never opened")), 5000))]);
  await b.collection("todos").insert({ title: "b's secret" });
  const d = await todos().insert({ title: "live" });
  await todos().update(d.id, { done: true });
  await todos().delete(d.id);
  for (let i = 0; i < 50 && got.length < 3; i++) await new Promise((r) => setTimeout(r, 50));
  sub.close();
  const types = got.map((e) => e.type).join(",");
  assert(types === "insert,update,delete", "events: " + JSON.stringify(got));
  assert(!got.some((e) => e.doc && e.doc.data && e.doc.data.title === "b's secret"), "leaked b's doc");
});

console.log("\nstorage");
const avatar = () => `${ua.id}/avatar-${run}.png`;
const png = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 255]);
await check("upload binary to own folder", async () => {
  const m = await a.bucket("avatars").upload(avatar(), png, { contentType: "image/png" });
  assert(m.size === png.length && m.content_type === "image/png", "meta: " + JSON.stringify(m));
});
await check("create-only upload of an existing path is 409", () =>
  rejects(a.bucket("avatars").upload(avatar(), png, { upsert: false }), 409));
await check("can't write into someone else's folder", () =>
  rejects(b.bucket("avatars").upload(avatar(), png), 403));
await check("download round-trips bytes", async () => {
  const buf = new Uint8Array(await a.bucket("avatars").download(avatar(), { as: "arrayBuffer" }));
  assert(buf.length === png.length && buf.every((v, i) => v === png[i]), "bytes differ");
});
await check("publicUrl works with plain fetch (no key)", async () => {
  const r = await fetch(a.bucket("avatars").publicUrl(avatar()));
  assert(r.ok && r.headers.get("content-type") === "image/png", "public fetch " + r.status);
  assert((r.headers.get("content-security-policy") || "").includes("sandbox"), "sandboxed");
});
await check("private bucket: authenticatedUrl for owner, 404 for others", async () => {
  const p = `${ua.id}/notes-${run}.txt`;
  await a.bucket("private").upload(p, "dear diary");
  const r = await fetch(await a.bucket("private").authenticatedUrl(p));
  assert(r.ok && (await r.text()) === "dear diary", "owner url " + r.status);
  await rejects(b.bucket("private").download(p), 404);
  const r2 = await fetch(a.bucket("private").publicUrl(p));
  assert(r2.status === 401, "keyless private fetch: " + r2.status);
});
await check("list files", async () => {
  const l = await a.bucket("private").list();
  assert(l.files.length === 1 && l.files[0].path.startsWith(ua.id + "/"), JSON.stringify(l));
  const lb = await b.bucket("private").list();
  assert(lb.files.length === 0, "b sees a's files");
});
await check("remove file", async () => {
  await a.bucket("avatars").remove(avatar());
  const r = await fetch(a.bucket("avatars").publicUrl(avatar()));
  assert(r.status === 404, "after delete " + r.status);
});

console.log("\nraw key-value (service key)");
const k = `e2e/${run}`;
await check("kv put/get json, text and TTL", async () => {
  const w = await admin.kv.put(k + "/cfg", { theme: "dark" });
  assert(w.version, "version");
  assert((await admin.kv.get(k + "/cfg", { as: "json" })).theme === "dark", "json");
  await admin.kv.put(k + "/note", "hi", { ttl: "1h" });
  assert((await admin.kv.get(k + "/note")) === "hi", "text");
  assert((await admin.kv.get(k + "/missing")) === null, "missing → null");
});
await check("kv compare-and-set", async () => {
  const w = await admin.kv.put(k + "/counter", "1");
  await rejects(admin.kv.put(k + "/counter", "2", { ifVersion: "1" }), 412);
  await admin.kv.put(k + "/counter", "2", { ifVersion: w.version });
  await rejects(admin.kv.put(k + "/counter", "3", { ifAbsent: true }), 412);
});
await check("kv scan is namespaced", async () => {
  const s = await admin.kv.scan({ prefix: k + "/" });
  const keys = s.items.map((i) => i.key).sort();
  assert(JSON.stringify(keys) === JSON.stringify([k + "/cfg", k + "/counter", k + "/note"]), "keys " + keys);
  const all = await admin.kv.scan({ prefix: "" , limit: 1000});
  assert(!all.items.some((i) => i.key.startsWith("og/") || i.key.includes("auth/")), "scan escaped namespace");
});
await check("kv batch and txn", async () => {
  const r = await admin.kv.batch([
    { op: "put", key: k + "/b1", value: "x" },
    { op: "get", key: k + "/cfg" },
  ]);
  assert(r.results && r.results.length === 2 && r.results[1].key === k + "/cfg", "batch " + JSON.stringify(r));
  const t = await admin.kv.txn({ ops: [{ op: "put", key: `{${run}}a`, value: "1" }, { op: "put", key: `{${run}}b`, value: "2" }] });
  assert(t && !t.error, "txn " + JSON.stringify(t));
  assert((await admin.kv.get(`{${run}}b`)) === "2", "txn applied");
});
await check("kv rejects users and the anon key", async () => {
  await rejects(a.kv.get(k + "/cfg"), 403);
  await rejects(nobody.kv.get(k + "/cfg"), 403);
});
await check("kv delete", async () => {
  await admin.kv.delete(k + "/cfg");
  assert((await admin.kv.get(k + "/cfg")) === null, "gone");
});

console.log("\nadmin (service key)");
await check("config", async () => {
  const c = await admin.admin.config();
  assert(c.collections.todos && c.buckets.avatars && c.signup === true, JSON.stringify(c));
});
await check("users list / get / create", async () => {
  let found = false;
  let after;
  do {
    const p = await admin.admin.users.list({ limit: 100, after });
    found ||= p.users.some((u) => u.id === ua.id);
    after = p.next;
  } while (after && !found);
  assert(found, "user a listed");
  assert((await admin.admin.users.get(ub.id)).email === emailB, "get");
  const c = await admin.admin.users.create({ email: `carol+${run}@example.com`, password: pw });
  await admin.admin.users.delete(c.id);
});
await check("asUser acts with a user's token", async () => {
  const s = await b.auth.getSession();
  const l = await admin.asUser(s.access_token).collection("todos").list();
  assert(l.items.length === 1 && l.items[0].owner === ub.id, "b's own todo via asUser");
});
await check("admin sign-out revokes a user's sessions", async () => {
  await admin.admin.users.signOut(ub.id);
  await rejects(b.auth.getUser(), 401); // refresh also fails → SIGNED_OUT
  assert((await b.auth.getSession()) === null, "b's client cleared its session");
});
await check("admin delete user", async () => {
  await admin.admin.users.delete(ub.id);
  await rejects(admin.admin.users.get(ub.id), 404);
});

console.log("\nsign-out");
await check("global signOut revokes access tokens", async () => {
  const s = await a.auth.getSession();
  await a.auth.signOut({ scope: "global" });
  const r = await fetch(URL_ + "/v1/auth/user", { headers: { apikey: anon, Authorization: "Bearer " + s.access_token } });
  assert(r.status === 401, "old access token: " + r.status);
  await admin.admin.users.delete(ua.id);
});

console.log(`\n${passed} passed, ${failures.length} failed`);
if (failures.length) {
  console.log("failed:\n  - " + failures.join("\n  - "));
  process.exit(1);
}
