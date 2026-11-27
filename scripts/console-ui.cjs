// Drives the developer console in a headless browser, like a developer
// would: sign up, create a project, keys, snippets, rules, data browser,
// rename, key rotation, delete. Run it through scripts/ui-test.sh.
//
//   node scripts/console-ui.cjs <platform-url> <app-origin-url> <screenshot-dir>
//
// Needs playwright-core (`npm i -g playwright-core`, or set PLAYWRIGHT_CORE
// to its directory) and Chrome (CHROME_PATH, default /usr/bin/google-chrome).
const fs = require("fs");
function loadPlaywright() {
  for (const p of [process.env.PLAYWRIGHT_CORE, "playwright-core"].filter(Boolean)) {
    try { return require(p); } catch {}
  }
  console.error("playwright-core not found: npm i -g playwright-core, or set PLAYWRIGHT_CORE=/path/to/node_modules/playwright-core");
  process.exit(2);
}
const { chromium } = loadPlaywright();
const CHROME = process.env.CHROME_PATH || ["/usr/bin/google-chrome", "/usr/bin/chromium-browser", "/usr/bin/chromium"].find((p) => fs.existsSync(p));

const [PF, APP, SHOTS] = process.argv.slice(2);
let passed = 0, failed = 0;
async function step(name, fn) {
  try { await fn(); passed++; console.log("  ok  ", name); }
  catch (e) { failed++; console.log("  FAIL", name, "\n       ", (e.message || e).split("\n")[0]); }
}

(async () => {
  const browser = await chromium.launch(CHROME ? { executablePath: CHROME } : {});
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 860 } });
  await ctx.grantPermissions(["clipboard-read", "clipboard-write"], { origin: PF });
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push("pageerror: " + e.message));
  page.on("console", (m) => { if (m.type() === "error") errors.push("console: " + m.text()); });
  const t = { timeout: 8000 };
  // Clean, viewport-sized screenshots (used in the README).
  const shot = async (name) => {
    await page.evaluate(() => { document.querySelector("#toast")?.setAttribute("hidden", ""); window.scrollTo(0, 0); });
    await page.screenshot({ path: `${SHOTS}/${name}.png` });
  };

  await step("landing page renders sign-in", async () => {
    await page.goto(PF + "/");
    await page.getByRole("heading", { name: /A backend for your app/ }).waitFor(t);
    await shot("console-landing");
  });
  await step("create developer account", async () => {
    await page.getByRole("tab", { name: "Create account" }).click();
    await page.fill("[name=email]", `dev${Date.now()}@example.com`);
    await page.fill("[name=password]", "developer password");
    await page.click("#authSubmit");
    await page.getByRole("heading", { name: "Projects" }).waitFor(t);
    await page.getByText("No projects yet.").waitFor(t);
  });
  await step("create a project", async () => {
    await page.click("#newProject");
    await page.fill("#newForm [name=name]", "My Todo App");
    await page.click("#newForm button.primary");
    await page.locator("#pName", { hasText: "My Todo App" }).waitFor(t);
  });
  let url, anon, service;
  await step("API tab shows URL, anon key, hidden service key", async () => {
    url = await page.textContent("#kUrl");
    anon = await page.textContent("#kAnon");
    if (!/\/p\/[a-z0-9]{16}$/.test(url)) throw new Error("url " + url);
    if (anon.split(".").length !== 3) throw new Error("anon key " + anon);
    if (!(await page.textContent("#kService")).startsWith("•")) throw new Error("service key not hidden");
    await page.click("#reveal");
    service = await page.textContent("#kService");
    if (service.split(".").length !== 3 || service === anon) throw new Error("service key " + service);
    await page.click("#reveal");
  });
  await step("copy button copies the service key (even while hidden)", async () => {
    await page.click("[data-copy=kService]");
    const clip = await page.evaluate(() => navigator.clipboard.readText());
    if (clip !== service) throw new Error("clipboard: " + clip.slice(0, 20));
  });
  await step("test connection succeeds", async () => {
    await page.click("#testConn");
    await page.locator("#connStatus.ok").waitFor(t);
    await shot("console-api");
  });
  await step("snippets contain the real URL and key", async () => {
    for (const name of ["Browser (JS)", "Node / server", ".env", "curl", "fetch"]) {
      await page.locator("#snipTabs button", { hasText: name }).click();
      const s = await page.textContent("#snippet");
      if (!s.includes(url) && !s.includes(PF)) throw new Error(name + " lacks URL");
    }
    await page.locator("#snipTabs button", { hasText: "Browser (JS)" }).click();
    if (!(await page.textContent("#snippet")).includes(anon)) throw new Error("browser snippet lacks anon key");
  });

  await step("rules: add a collection and save", async () => {
    await page.getByRole("tab", { name: "Access rules" }).click();
    if ((await page.locator("#colRows tr").count()) !== 1) throw new Error("default collections");
    await page.click("#addCol");
    const row = page.locator("#colRows tr").last();
    await row.locator("[data-k=name]").fill("posts");
    await row.locator("[data-k=read]").selectOption("public");
    await row.locator("[data-k=create]").selectOption("authenticated");
    await page.fill("#cors", "*");
    await page.click("#saveRules");
    await page.locator("#rulesStatus.ok").waitFor(t);
    await shot("console-rules");
  });
  await step("rules: invalid name is rejected in the page", async () => {
    await page.click("#addCol");
    await page.locator("#colRows tr").last().locator("[data-k=name]").fill("bad name!");
    await page.click("#saveRules");
    await page.locator("#rulesStatus.err").waitFor(t);
    await page.locator("#colRows tr").last().locator("button").click();
  });
  await step("saved rules are live on the project API", async () => {
    const r = await fetch(url + "/v1/admin/config", { headers: { apikey: service } }).then((r) => r.json());
    if (!r.collections.posts || r.collections.posts.read !== "public" || r.collections.posts.create !== "authenticated")
      throw new Error(JSON.stringify(r.collections));
  });

  await step("generated browser snippet works from another website (CORS)", async () => {
    const app = await ctx.newPage();
    app.on("pageerror", (e) => errors.push("app pageerror: " + e.message));
    await app.goto(APP + "/");
    const out = await app.evaluate(async ({ PF, url, anon }) => {
      const { createClient } = await import(PF + "/sdk/oceangate.js");
      const og = createClient(url, anon);
      await og.auth.signUp({ email: `ada${Date.now()}@example.com`, password: "correct horse" });
      const todos = og.collection("todos");
      const doc = await todos.insert({ title: "Buy milk", done: false });
      await todos.update(doc.id, { done: true });
      const { items } = await todos.list({ where: { done: true } });
      const post = await og.collection("posts").insert({ title: "hi" });
      return { origin: location.origin, n: items.length, title: items[0]?.data.title, post: !!post.id };
    }, { PF, url, anon });
    if (out.origin === new URL(PF).origin) throw new Error("not cross-origin");
    if (out.n !== 1 || out.title !== "Buy milk" || !out.post) throw new Error(JSON.stringify(out));
    await app.close();
  });

  await step("data browser opens with the project's users and documents", async () => {
    await page.getByRole("tab", { name: "Data" }).click();
    await page.click("#openData");
    await page.waitForURL(/\/p\/[a-z0-9]{16}\/admin\/$/, t);
    await page.locator("#users tr td", { hasText: /^ada\d+@example\.com$/ }).waitFor(t);
    await page.getByRole("button", { name: "Documents" }).click();
    await page.fill("#docForm [name=custom]", "todos");
    await page.click("#docForm button.primary");
    await page.locator("#docs pre", { hasText: "Buy milk" }).waitFor(t);
    await shot("data-browser");
    await page.click("#back");
    await page.getByRole("heading", { name: "Projects" }).waitFor(t);
  });

  await step("project card is listed; reopen it", async () => {
    await page.locator(".card", { hasText: "My Todo App" }).click();
    await page.locator("#pName", { hasText: "My Todo App" }).waitFor(t);
  });
  await step("settings: rename", async () => {
    await page.getByRole("tab", { name: "Settings" }).click();
    await page.fill("#renameForm [name=name]", "Todo App v2");
    await page.click("#renameForm button");
    await page.locator("#pName", { hasText: "Todo App v2" }).waitFor(t);
  });
  await step("settings: regenerate keys (old key stops working)", async () => {
    await page.click("#rotate");
    await page.click("#cOk");
    await page.locator("[data-panel=api]:not([hidden])").waitFor(t);
    await page.waitForFunction((old) => document.querySelector("#kAnon").textContent !== old, anon, t);
    const r = await fetch(url + "/v1/admin/config", { headers: { apikey: service } });
    if (r.status !== 401) throw new Error("old service key still works: " + r.status);
  });
  await step("settings: delete needs the name typed, then removes the project", async () => {
    await page.getByRole("tab", { name: "Settings" }).click();
    await page.click("#delete");
    if (!(await page.isDisabled("#cOk"))) throw new Error("delete enabled before typing the name");
    await page.fill("#cType", "Todo App v2");
    await page.click("#cOk");
    await page.getByText("No projects yet.").waitFor(t);
    const r = await fetch(url + "/health");
    if (r.status !== 404) throw new Error("deleted project still served: " + r.status);
  });
  await step("sign out", async () => {
    await page.click("#signOut");
    await page.getByRole("heading", { name: /A backend for your app/ }).waitFor(t);
  });
  await step("signed-out state survives a reload", async () => {
    await page.reload();
    await page.getByRole("heading", { name: /A backend for your app/ }).waitFor(t);
  });

  console.log(`\nconsole UI: ${passed} passed, ${failed} failed`);
  if (errors.length) { console.log("browser errors:\n  " + errors.join("\n  ")); }
  await browser.close();
  process.exit(failed || errors.length ? 1 : 0);
})();
