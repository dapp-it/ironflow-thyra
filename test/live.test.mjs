// SPDX-License-Identifier: Apache-2.0
// The real container and a real browser with a virtual authenticator:
//   DOOR_LIVE=1 DOOR_PLAYWRIGHT=/path/to/node_modules/playwright node --test test/live.test.mjs
// It needs Docker with compose, the image, openssl and a Playwright of yours with its Chromium; nothing here fetches one.
// It makes what is named door-test-1 and door-test-2 and removes it, one name at a time. DOOR_SHOTS=folder keeps pictures.
import assert from "node:assert/strict";
import { execFile, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import { once } from "node:events";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import https from "node:https";
import net from "node:net";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, afterEach, before, describe, test } from "node:test";
import tls from "node:tls";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const LIVE = process.env.DOOR_LIVE === "1";
const skip = LIVE ? false : "the live test runs only with DOOR_LIVE=1: it starts containers";
const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const HOST = "door.localhost";
const PORT = process.env.DOOR_TEST_PORT ?? "18443";
const BASE = `https://${HOST}:${PORT}`;
const REALM = `${BASE}/realms/door`;
const GOOGLE_ID = "door-test.apps.example";
// Made anew for every run, and looked for in every log at the end.
const secret = () => crypto.randomBytes(18).toString("hex");
const [GOOGLE_SECRET, DESK_WORD, OUTSIDE_SECRET] = [secret(), secret(), secret()];
const SHOTS = process.env.DOOR_SHOTS;
const pause = (ms) => new Promise((done) => setTimeout(done, ms));
const b64 = (bytes) => Buffer.from(bytes).toString("base64url");
let work, browser, ca, app, APP, APP_CLIENT;
const people = new Set();

const run = (command, args, options = {}) => spawnSync(command, args, { encoding: "utf8", maxBuffer: 1 << 26, ...options });
const must = (command, args, options) => {
  const done = run(command, args, options);
  assert.equal(done.status, 0, `${command} ${args.join(" ")}\n${done.stdout}\n${done.stderr}`);
  return done.stdout;
};

/** One request over TLS, checked against the test's own certificate; the name leads to this computer. */
const ask = (url, { method = "GET", form, json, headers = {} } = {}) => new Promise((done, fail) => {
  const body = form ? new URLSearchParams(form).toString() : json ? JSON.stringify(json) : undefined;
  const kind = form ? { "content-type": "application/x-www-form-urlencoded" } : json ? { "content-type": "application/json" } : {};
  const request = https.request(url, { method: body ? "POST" : method, ca, headers: { ...kind, ...headers }, timeout: 20_000,
    lookup: (_name, options, back) => (options.all ? back(null, [{ address: "127.0.0.1", family: 4 }]) : back(null, "127.0.0.1", 4)) },
  (answer) => {
    let text = "";
    answer.setEncoding("utf8").on("data", (part) => { text += part; }).on("end", () => done({ status: answer.statusCode, headers: answer.headers, text }));
  });
  request.on("timeout", () => request.destroy(new Error("no answer in 20 s"))).on("error", fail);
  request.end(body);
});

/** The commands of a page as they stand there: the first block of them after a place in its text. */
function commands(page, place) {
  const text = readFileSync(join(ROOT, page), "utf8"), at = text.indexOf(place);
  assert.ok(at >= 0, `${page} says no more: ${place}`);
  return text.slice(at).match(/^```bash\n([\s\S]*?)^```$/m)[1];
}

/** A door of its own data, started as INSTALL.md says. */
function door(project, declared, realm = join(ROOT, "realm/door-realm.json")) {
  const env = join(work, `${project}.env`);
  const all = { DOOR_HOST: HOST, DOOR_PORT: PORT, DOOR_CERTIFICATE: join(work, "cert.pem"),
    DOOR_CERTIFICATE_KEY: join(work, "key.pem"), DOOR_DATA_FILES: join(work, "data"), ...declared };
  writeFileSync(env, Object.entries(all).map(([key, value]) => `${key}=${value}\n`).join(""));
  // For the test alone: Keycloak trusts the test's certificate when it calls the stand-in, and finds the test's mail server.
  const extra = join(work, "extra.yml");
  const more = `    extra_hosts: ["mail.localhost:host-gateway"]\n    environment: {KC_TRUSTSTORE_PATHS: /run/secrets/certificate.pem}\n`
    + `    volumes: ["${realm}:/opt/keycloak/data/import/door-realm.json:ro"]\n`;
  writeFileSync(extra, `services:\n  door:\n${more}  desk:\n${more}`);
  const clean = Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith("DOOR_")));
  const here = (args) => ["compose", "-p", project, "--env-file", env, "-f", join(ROOT, "compose.yml"), "-f", extra, ...args];
  const compose = (...args) => must("docker", here(args), { env: clean });
  const answers = async () => {
    for (let left = 120; left > 0; left--) {
      try { if ((await ask(`${REALM}/.well-known/openid-configuration`)).status === 200) return; } catch { /* not up yet */ }
      await pause(2000);
    }
    assert.fail(`the door did not answer\n${compose("logs", "--no-color").slice(-6000)}`);
  };
  const manage = (args) => ["exec", "-T", "desk", "/opt/keycloak/bin/kcadm.sh", ...args, "--config", "/tmp/kcadm.config"];
  const kcadm = (...args) => compose(...manage(args));
  /** What the database holds, one row a line. */
  const query = (text) => compose("exec", "-T", "data", "psql", "-U", "postgres", "-d", "door", "-v", "ON_ERROR_STOP=1", "-Atc", text).trim();
  const at = {
    compose,
    open: async () => { compose("up", "-d", "--pull", "never", "door"); await answers(); },
    answers,
    logs: () => compose("logs", "--no-color"),
    query,
    /** What somebody can prove themself with in the realm `door`: the kinds, in one line. The stand-in for an outside provider knows the same addresses. */
    held: (email) => query(`select string_agg(c.type, ' ' order by c.type) from user_entity u join realm r on r.id = u.realm_id and r.name = 'door' join credential c on c.user_id = u.id where u.email = '${email}'`),
    /** Types a page's commands into a shell, in a folder that has a private/ as the page's reader has. `docker compose` means this door. */
    type: (text) => {
      mkdirSync(join(work, "private"), { recursive: true });
      const shell = 'docker() { if [ "$1" = compose ]; then shift; set -- "${HERE[@]}" "$@"; fi; command docker "$@"; }';
      const quoted = here([]).map((one) => `'${one}'`).join(" ");
      const kc = commands("INSTALL.md", "## The operator's desk").match(/^kc\(\) .*$/m)[0];
      return run("bash", ["-c", `HERE=(${quoted})\n${shell}\n${kc}\n${text}`], { env: clean, cwd: work });
    },
    kcadm,
    /** The same without holding this process: it has a letter to receive meanwhile. */
    kcadmWaiting: (...args) => promisify(execFile)("docker", here(manage(args)), { env: clean }),
    /** How much the realm `door` keeps for somebody: their sessions (offline_user_session), what is joined to them from outside (federated_identity). */
    of: (email, table) => query(`select count(*) from ${table} t join user_entity u on u.id = t.user_id join realm r on r.id = u.realm_id and r.name = 'door' where u.email = '${email}'`),
    /** All that is there for somebody afterwards. A refused try changes none of it. */
    state: (email) => ({ holds: at.held(email), joined: at.of(email, "federated_identity"), sessions: at.of(email, "offline_user_session") }),
    /** The operator's desk: door shut, desk open, a manager for the time of the work and gone after it. */
    desk: async (doing) => {
      compose("stop", "door");
      compose("--profile", "desk", "run", "--rm", "-T", "--no-deps", "-e", `DESK_PASSWORD=${DESK_WORD}`, "desk",
        "bootstrap-admin", "user", "--optimized", "--username", "desk", "--password:env", "DESK_PASSWORD");
      compose("--profile", "desk", "up", "-d", "--pull", "never", "desk");
      await answers();
      const trust = `${compose("exec", "-T", "desk", "mktemp", "-d", "/tmp/trust.XXXXXX").trim()}/door.p12`;
      compose("exec", "-T", "desk", "keytool", "-importcert", "-noprompt", "-alias", "door", "-file", "/run/secrets/certificate.pem",
        "-keystore", trust, "-storepass", "changeit");
      kcadm("config", "truststore", "--trustpass", "changeit", trust);
      kcadm("config", "credentials", "--server", `https://${HOST}:8443`, "--realm", "master", "--user", "desk", "--password", DESK_WORD);
      await doing();
      const [me] = JSON.parse(kcadm("get", "users", "-r", "master", "-q", "username=desk"));
      kcadm("delete", `users/${me.id}`, "-r", "master");
      compose("--profile", "desk", "rm", "-sf", "desk");
      await at.open();
    },
    remove: () => {
      if (SHOTS) writeFileSync(join(SHOTS, `${project}.log`), run("docker", ["compose", "-p", project, "logs", "--no-color"]).stdout);
      for (const one of ["door", "desk", "data"]) run("docker", ["rm", "-f", `${project}-${one}-1`]);
      for (const one of ["door", "desk", "data"]) run("docker", ["rmi", `${project}-${one}`]);
      for (const one of ["default", "data"]) run("docker", ["network", "rm", `${project}_${one}`]);
      run("docker", ["volume", "rm", `${project}_data`]);
      assert.equal(must("docker", ["ps", "-aq", "--filter", `label=com.docker.compose.project=${project}`]).trim(), "", "a container is left");
      assert.equal(must("docker", ["volume", "ls", "-q", "--filter", `name=${project}_`]).trim(), "", "a volume is left");
    },
  };
  return at;
}

/** A person: a browser of their own and a device that holds their passkeys. */
async function person({ language = "en-GB", verified = true } = {}) {
  const context = await browser.newContext({ locale: language, viewport: { width: 1280, height: 900 } });
  const outside = new Set();
  context.on("request", (request) => {
    const url = new URL(request.url());
    if (url.protocol.startsWith("http") && ![HOST, "app.localhost"].includes(url.hostname)) outside.add(url.href);
    if (me.asked && url.href.startsWith(me.asked.back) && url.searchParams.has("code")) me.code = url.searchParams.get("code");
  });
  // Why the browser could not load something, by its own word: an error page of the browser says nothing afterwards.
  context.on("requestfailed", (request) => me.unloaded.push(`${new Date().toISOString()} ${request.failure()?.errorText} ${new URL(request.url()).pathname}`));
  const page = await context.newPage();
  page.setDefaultTimeout(20_000);
  // The page asks for a name of the passkey. `naming` is what this person types; undefined: they take what is suggested.
  page.on("dialog", (dialog) => { me.suggested.push(dialog.defaultValue()); return dialog.accept(me.naming ?? dialog.defaultValue()); });
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const device = async (transport = "internal") => (await cdp.send("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", transport,
    hasResidentKey: true, hasUserVerification: true, isUserVerified: verified, automaticPresenceSimulation: true } })).authenticatorId;
  const me = { unloaded: [], suggested: [], naming: undefined, context, page, cdp, outside, device, authenticator: await device(),
    name: people.size, keys: async (id = me.authenticator) => (await cdp.send("WebAuthn.getCredentials", { authenticatorId: id })).credentials };
  people.add(me);
  return me;
}

/** The way an application asks for a sign-in: a code, PKCE, one exact address. */
function request(extra = {}, client = "account-console", back = `${REALM}/account/`) {
  const verifier = b64(crypto.randomBytes(32));
  const query = { client_id: client, redirect_uri: back, response_type: "code", scope: "openid", state: "s", nonce: "n",
    code_challenge: b64(crypto.createHash("sha256").update(verifier).digest()), code_challenge_method: "S256", ...extra };
  for (const key of Object.keys(query)) if (query[key] === null) delete query[key];
  return { url: `${REALM}/protocol/openid-connect/auth?${new URLSearchParams(query)}`, verifier, client, back };
}
async function start(me, extra, client) {
  me.asked = request(extra, ...(client ?? APP_CLIENT));
  me.code = null;
  await me.page.goto(me.asked.url);
}
/** The claims of the person who is in now, from the code the application got. */
async function claims(me) {
  for (let left = 100; !me.code && left > 0; left--) await pause(200);
  assert.ok(me.code, `no code came; the page is ${me.page.url()}`);
  const { code } = me;
  const answer = await ask(`${REALM}/protocol/openid-connect/token`, { form: { grant_type: "authorization_code", code,
    client_id: me.asked.client, redirect_uri: me.asked.back, code_verifier: me.asked.verifier } });
  assert.equal(answer.status, 200, answer.text);
  return JSON.parse(Buffer.from(JSON.parse(answer.text).id_token.split(".")[1], "base64url"));
}
/** A click on a button whose work is done by a script: the script comes just after the button. */
async function press(page, button) {
  const one = typeof button === "string" ? page.locator(button) : button;
  await one.waitFor();
  await page.waitForLoadState("load");
  await one.click();
}
/** The page's own choice of a language. A person who is known keeps theirs, whatever the application asks for. */
async function speak(me, language) {
  const choice = me.page.locator("#login-select-toggle");
  await choice.waitFor();
  if (await me.page.locator("html").getAttribute("lang") !== language)
    await choice.selectOption(await choice.locator(`option[value$="kc_locale=${language}"]`).getAttribute("value"));
  await me.page.locator(`html[lang=${language}]`).waitFor();
}
/** The same before anybody is known, and said even when the page speaks it already: then it also holds against the language
    the account keeps. On the page that asks for a recovery code it is too late: there it leads to the passkey's page. */
async function insist(me, language) {
  await speak(me, language === "de" ? "en" : "de");
  await speak(me, language);
}
/** The page with recovery codes on asks for the address first: somebody types one and goes on. */
async function typeAddress(me, email) {
  // The browser offers a passkey it holds by itself; whoever types is quicker than that.
  const offers = (enabled) => me.cdp.send("WebAuthn.setAutomaticPresenceSimulation", { authenticatorId: me.authenticator, enabled });
  await offers(false);
  await start(me);
  await me.page.locator("#username").fill(email);
  const answer = me.page.waitForResponse((one) => one.request().method() === "POST" && one.url().includes("/login-actions/"));
  await me.page.locator("#kc-login").click();
  await answer;
  await offers(true);
  await pause(1000);
  await me.page.waitForLoadState();
}
/** Their passkey on that page or on the next one. Beside an address the browser offers it by itself, so the page may be gone before the click. */
async function usePasskey(me) {
  for (let left = 20; left > 0 && await signInButton(me.page).count().catch(() => 0); left--) {
    await signInButton(me.page).click({ timeout: 1000 }).catch(() => {});
    await pause(500);
  }
}
/** Somebody who gave their address and closed the page where the passkey is made: an account with nothing to prove. */
async function giveUp(email) {
  const closed = await person();
  await start(closed);
  await closed.page.locator("#kc-registration a").click();
  await closed.page.locator("#email").fill(email);
  await closed.page.locator("#kc-register-form input[type=submit]").click();
  await closed.page.locator("#registerWebAuthn").waitFor();
  await closed.context.close();
}
/** Somebody with an account of their own, whose key is known here and no longer in their device: no browser offers it by itself. */
async function stranger(email) {
  const thief = await person();
  await register(thief, email);
  const [key] = await thief.keys();
  await thief.cdp.send("WebAuthn.clearCredentials", { authenticatorId: thief.authenticator });
  await thief.context.clearCookies();
  return { thief, key };
}
/** Recovery codes, made by somebody who is in or comes in with their passkey: the codes. */
async function makeCodes(me) {
  await start(me, { kc_action: "CONFIGURE_RECOVERY_AUTHN_CODES" });
  await usePasskey(me);
  await me.page.locator("#kcRecoveryCodesConfirmationCheck").waitFor();
  return codesShown(me);
}
/** From the page that comes after the address to the one that asks for a code. */
async function askForCode(me) {
  if (!await me.page.locator("#recoveryCodeInput").count()) {
    if (await me.page.locator("#try-another-way").count()) await me.page.locator("#try-another-way").click();
    await me.page.getByRole("button", { name: /Recovery|Wiederherstellung/i }).click();
  }
  await me.page.locator("#recoveryCodeInput").waitFor();
}
const codesShown = async (me) => (await me.page.locator("#kc-recovery-codes-list li").allInnerTexts()).map((one) => one.replace(/^\s*\d+[.:]\s*/, "").replace(/\W/g, ""));
async function keepCodes(me) {
  await me.page.locator("#kcRecoveryCodesConfirmationCheck").check();
  await me.page.locator("#saveRecoveryAuthnCodesBtn").click();
}
const signInButton = (page) => page.locator("#authenticateWebAuthnButton");
/** What the page says, for the test's own output: one line. */
const told = async (page) => (await page.locator("main").innerText()).replace(/\s+/g, " ").trim();
const seesSignIn = (page) => signInButton(page).waitFor();
/** In now: the claims. Not in: the sign-in page, or null when something else stands there. */
async function isIn(me) {
  await start(me);
  return new URL(me.page.url()).hostname === "app.localhost" ? claims(me) : null;
}
async function register(me, email) {
  await start(me);
  await me.page.locator("#kc-registration a").click();
  await me.page.locator("#email").fill(email);
  await me.page.locator("#kc-register-form input[type=submit]").click();
  await press(me.page, "#registerWebAuthn");
  return claims(me);
}

/** Pictures of a page, light and dark, on a computer and on two phones; nothing of it beside the screen, and the gate around its card. */
async function look(me, name) {
  const { page } = me;
  const pale = [];
  assert.equal(await page.locator("html").getAttribute("lang"), name.slice(-2), `the language of ${name}`);
  for (const colorScheme of ["light", "dark"]) {
    await page.emulateMedia({ colorScheme });
    await pause(400);
    for (const width of [1280, 390, 320]) {
      await page.setViewportSize({ width, height: 900 });
      await pause(150);
      const wide = await page.evaluate(() => document.documentElement.scrollWidth);
      assert.ok(wide <= width, `${name} is ${wide} px wide at ${width} px`);
      assert.deepEqual(await page.evaluate(misplaced), [], `${name} at ${width} px: out of the card, or a code on two lines`);
      assert.deepEqual(await page.evaluate(ungated), [], `${name} at ${width} px: the gate`);
      pale.push(...(await page.evaluate(contrasts)).filter((one) => one.ratio < 4.5).map((one) => ({ name, colorScheme, width, ...one })));
      if (SHOTS) await page.screenshot({ path: join(SHOTS, `${name}-${colorScheme}-${width}.png`), fullPage: true });
    }
  }
  if (/^sign-in-(..|as-it-comes-..)$/.test(name)) {
    // A small phone, also at twice the text size: the button is on the first screen, and nothing sticks out sideways.
    await page.setViewportSize({ width: 320, height: 568 });
    for (const size of ["100%", "200%"]) {
      await page.evaluate((one) => { document.documentElement.style.fontSize = one; scrollTo(0, 0); }, size);
      await pause(150);
      const button = await page.locator("#authenticateWebAuthnButton").boundingBox();
      if (SHOTS) await page.screenshot({ path: join(SHOTS, `${name}-first-screen-${size.slice(0, 3)}.png`) });
      assert.ok(button.y >= 0 && button.y + button.height <= 568, `${name}, text at ${size}: the button ends at ${button.y + button.height} of 568`);
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320, `${name}, text at ${size}: the width`);
    }
    await page.evaluate(() => { document.documentElement.style.fontSize = ""; });
  }
  await page.emulateMedia({ colorScheme: "light" });
  await page.setViewportSize({ width: 1280, height: 900 });
  assert.deepEqual(pale, [], "text that is hard to read");
}

/** In the page: buttons that stick out of the card's text, codes that do not stand on one line, and a provider's name that runs into its sign. */
function misplaced() {
  const card = document.querySelector(".pf-v5-c-login__main-body")?.getBoundingClientRect();
  const out = [...document.querySelectorAll(".pf-v5-c-login__main-body button")].filter((one) => one.checkVisibility())
    .filter((one) => one.getBoundingClientRect().right > card.right - 16);
  const broken = [...document.querySelectorAll("#kc-recovery-codes-list li")].filter((one) => one.getClientRects().length > 1
    || one.getBoundingClientRect().height > 1.9 * parseFloat(getComputedStyle(one).fontSize));
  const tight = [...document.querySelectorAll("#kc-social-providers a")].filter((one) => {
    const name = document.createRange();
    name.selectNodeContents(one.querySelector("span"));
    return name.getBoundingClientRect().left - one.querySelector("img").getBoundingClientRect().right < 7.5;
  });
  return [...out, ...broken, ...tight].map((one) => one.innerText.trim());
}

/** In the page: what is wrong with the gate. It is drawn on Keycloak's own frame, so this turns red when that frame changes. */
function ungated() {
  const box = (one) => document.querySelector(one).getBoundingClientRect();
  const [lintel, card, frame] = [box("#kc-header"), box("main.pf-v5-c-login__main"), box(".pf-v5-c-login__container")];
  const drawn = (part) => getComputedStyle(document.querySelector(".pf-v5-c-login__container"), part);
  const [leaves, threshold] = [drawn("::before"), drawn("::after")];
  // the star is an ornament of the stylesheet's: whole, on the lintel, above the name
  const star = getComputedStyle(document.querySelector("#kc-header"), "::before"), name = box("#kc-header-wrapper");
  const wrong = {
    "the star does not stand above the name": star.width !== "24px" || star.height !== "24px" || !star.clipPath.startsWith("polygon(evenodd")
      || star.content !== '""' || name.top - lintel.top < 24 || name.bottom > lintel.bottom,
    "the lintel is not across the top": lintel.top + scrollY !== 0 || lintel.width < innerWidth - 1,
    "no leaves above or below the card": card.top - lintel.bottom < 48 || frame.bottom - parseFloat(threshold.height) - card.bottom < 48,
    "the card is not in the middle": Math.abs(card.left + card.right - innerWidth) > 2 || card.width > innerWidth - 24,
    "the leaves are not as large as the space between lintel and threshold":
      Math.abs(parseFloat(leaves.height) - (frame.height - lintel.height - parseFloat(threshold.height))) > 1 || parseFloat(leaves.width) < innerWidth - 1,
    "the leaves are not drawn": (leaves.backgroundImage.match(/gradient\(/g) ?? []).length < 7,
    "the page does not end with the gate": Math.abs(document.documentElement.scrollHeight - Math.max(innerHeight, frame.height)) > 1 || frame.height < innerHeight - 1,
    "something lies over the card": [[0.5, 4], [0.5, card.height / 2]].some(([x, y]) => {
      const at = card.top + y;
      return at > 0 && at < innerHeight && !document.elementFromPoint(card.left + card.width * x, at)?.closest("main");
    }),
  };
  return Object.keys(wrong).filter((one) => wrong[one]);
}

/** In the page: every text that shows, with the contrast of its colour to the colour behind it (WCAG 2, 4.5 for text). */
function contrasts() {
  const rgb = (colour) => { const [r, g, b, a = 1] = colour.match(/[\d.]+/g).map(Number); return { r, g, b, a }; };
  const light = ({ r, g, b }) => [r, g, b].map((v) => v / 255).map((v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4))
    .reduce((sum, v, at) => sum + v * [0.2126, 0.7152, 0.0722][at], 0);
  const behind = (one) => { for (; one; one = one.parentElement) { const back = rgb(getComputedStyle(one).backgroundColor); if (back.a > 0.99) return back; } return { r: 255, g: 255, b: 255 }; };
  const seen = [...document.querySelectorAll("body *")].filter((one) => one.checkVisibility({ visibilityProperty: true })
    && !["SCRIPT", "STYLE", "OPTION"].includes(one.tagName) && !one.matches(":disabled")
    && ([...one.childNodes].some((node) => node.nodeType === 3 && node.data.trim()) || /^(submit|button)$/.test(one.type ?? "")));
  return seen.map((one) => {
    const [a, b] = [light(rgb(getComputedStyle(one).color)), light(behind(one))].sort((x, y) => y - x);
    return { text: (one.innerText || one.value || "").trim().slice(0, 40), ratio: Math.round(((a + 0.05) / (b + 0.05)) * 100) / 100 };
  });
}

/** What a device would sign, made here with a key taken out of the virtual one: with any origin and any flags. */
async function forge(page, key, { origin = BASE, flags = 0x05, rpId = HOST } = {}) {
  const challenge = (await page.content()).match(/challenge : "([\w-]+)"/)[1];
  const client = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge, origin, crossOrigin: false }));
  const count = Buffer.alloc(4);
  count.writeUInt32BE(key.signCount + 1000);
  const data = Buffer.concat([crypto.createHash("sha256").update(rpId).digest(), Buffer.from([flags]), count]);
  const signature = crypto.sign("sha256", Buffer.concat([data, crypto.createHash("sha256").update(client).digest()]),
    { key: Buffer.from(key.privateKey, "base64"), format: "der", type: "pkcs8" });
  await page.evaluate((values) => {
    for (const [id, value] of Object.entries(values)) document.getElementById(id).value = value;
    document.getElementById("webauth").requestSubmit();
  }, { clientDataJSON: b64(client), authenticatorData: b64(data), signature: b64(signature),
    credentialId: b64(Buffer.from(key.credentialId, "base64")), userHandle: b64(Buffer.from(key.userHandle, "base64")) });
  await page.waitForLoadState();
}

/** A mail server that keeps what it gets: TLS from the first byte, one letter at a time. */
async function mailbox() {
  const letters = [];
  const server = tls.createServer({ key: readFileSync(join(work, "key.pem")), cert: readFileSync(join(work, "cert.pem")) }, (socket) => {
    let letter = null, rest = "";
    socket.write("220 mail.localhost\r\n");
    socket.setEncoding("utf8").on("error", () => {}).on("data", (part) => {
      rest += part;
      for (let end; (end = rest.indexOf("\r\n")) >= 0;) {
        const line = rest.slice(0, end);
        rest = rest.slice(end + 2);
        if (letter !== null) {
          if (line !== ".") { letter += `${line}\n`; continue; }
          letters.push(letter.replace(/=\n/g, "").replace(/=3D/g, "="));
          letter = null;
          socket.write("250 kept\r\n");
        } else if (/^DATA/i.test(line)) { letter = ""; socket.write("354 go on\r\n"); }
        else if (/^QUIT/i.test(line)) socket.end("221 bye\r\n");
        else socket.write("250 ok\r\n");
      }
    });
  });
  await once(server.listen(0, "0.0.0.0"), "listening");
  return { letters, port: server.address().port, close: () => server.close() };
}

/** A second realm of the same Keycloak plays the outside provider. Its people have passwords: they are not the door's. */
function standIn(at, people, newPeople) {
  at.kcadm("create", "realms", "-s", "realm=outside", "-s", "enabled=true");
  at.kcadm("create", "clients", "-r", "outside", "-s", "clientId=door", "-s", `secret=${OUTSIDE_SECRET}`, "-s", "standardFlowEnabled=true",
    "-s", `redirectUris=["${REALM}/broker/outside/endpoint"]`);
  for (const email of people) {
    at.kcadm("create", "users", "-r", "outside", "-s", `username=${email}`, "-s", `email=${email}`, "-s", "emailVerified=true",
      "-s", "firstName=Out", "-s", "lastName=Side", "-s", "enabled=true");
    at.kcadm("set-password", "-r", "outside", "--username", email, "--new-password", "outside");
  }
  const there = `${BASE}/realms/outside/protocol/openid-connect`;
  const inside = `https://${HOST}:8443/realms/outside/protocol/openid-connect`;
  at.kcadm("create", "identity-provider/instances", "-r", "door", "-s", "alias=outside", "-s", "providerId=keycloak-oidc", "-s", "enabled=true",
    "-s", "displayName=Outside", "-s", "trustEmail=false", "-s", `firstBrokerLoginFlowAlias=outside sign-in, new people ${newPeople}`,
    "-s", "config.clientId=door", "-s", `config.clientSecret=${OUTSIDE_SECRET}`, "-s", "config.clientAuthMethod=client_secret_post",
    "-s", "config.defaultScope=openid email", "-s", `config.issuer=${BASE}/realms/outside`, "-s", `config.authorizationUrl=${there}/auth`,
    "-s", `config.tokenUrl=${inside}/token`, "-s", `config.userInfoUrl=${inside}/userinfo`, "-s", `config.jwksUrl=${inside}/certs`,
    "-s", "config.useJwksUrl=true", "-s", "config.validateSignature=true", "-s", "config.syncMode=IMPORT");
  // The same two rules Google has: this provider sends a name unasked, and none of it may stay.
  for (const one of JSON.parse(readFileSync(join(ROOT, "realm/door-realm.json"), "utf8")).identityProviderMappers)
    at.kcadm("create", "identity-provider/instances/outside/mappers", "-r", "door", "-b", JSON.stringify({ ...one, identityProviderAlias: "outside" }));
}
async function comeFromOutside(me, email, client) {
  await start(me, {}, client);
  await me.page.locator("#social-outside").click();
  // The provider keeps its own session: the second time it does not ask.
  await me.page.waitForLoadState();
  if (me.page.url().includes("/realms/outside/")) {
    await me.page.locator("#username").fill(email);
    await me.page.locator("#password").fill("outside");
    await me.page.locator("#kc-login").click();
    await me.page.waitForURL((url) => !url.pathname.startsWith("/realms/outside/"));
  }
}

const options = { skip, timeout: 900_000 };

before(async () => {
  if (!LIVE) return;
  assert.ok(process.env.DOOR_PLAYWRIGHT, "DOOR_PLAYWRIGHT is not declared: the folder of a playwright package");
  work = mkdtempSync(join(process.env.DOOR_WORK ?? tmpdir(), "door-live-"));
  if (SHOTS) mkdirSync(SHOTS, { recursive: true });
  must("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2", "-subj", `/CN=${HOST}`,
    "-addext", `subjectAltName=DNS:${HOST},DNS:mail.localhost,DNS:app.localhost`, "-keyout", join(work, "key.pem"), "-out", join(work, "cert.pem")]);
  ca = readFileSync(join(work, "cert.pem"));
  app = https.createServer({ key: readFileSync(join(work, "key.pem")), cert: ca }, (_, answer) => answer.end("<title>app</title>"));
  await once(app.listen(0, "127.0.0.1"), "listening");
  APP = `https://app.localhost:${app.address().port}/back`;
  APP_CLIENT = ["app", APP];
  // The certificate and the password between the door and its database, with the commands of INSTALL.md.
  mkdirSync(join(work, "data"), { mode: 0o700 });
  must("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "3650", "-subj", "/CN=data",
    "-addext", "subjectAltName=DNS:data", "-keyout", join(work, "data/key.pem"), "-out", join(work, "data/certificate.pem")]);
  writeFileSync(join(work, "data/password"), must("openssl", ["rand", "-hex", "32"]), { mode: 0o600 });
  writeFileSync(join(work, "google-secret"), GOOGLE_SECRET, { mode: 0o600 });
  // As INSTALL.md says: the containers are "nobody" and read these files through the group 1000.
  const keys = ["key.pem", "data/key.pem", "data/password", "google-secret"].map((name) => join(work, name));
  if (process.getgid() === 1000) must("chmod", ["640", ...keys]); else must("setfacl", ["-m", "g:1000:r", ...keys]);
  // The browser takes this one certificate as good. A browser that merely ignores a wrong one gives a page no passkey.
  const pin = crypto.createHash("sha256").update(new crypto.X509Certificate(ca).publicKey.export({ type: "spki", format: "der" })).digest("base64");
  browser = await createRequire(import.meta.url)(process.env.DOOR_PLAYWRIGHT).chromium.launch({ args: [`--ignore-certificate-errors-spki-list=${pin}`,
    // Nothing of this test leaves this computer, not even the way to Google.
    "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE *.localhost"] });
});
after(async () => {
  await browser?.close();
  app?.close();
  if (work) rmSync(work, { recursive: true, force: true });
});

// What stood in every open window when a test failed, and what the servers said until then: a later test may take them away.
afterEach(async (t) => {
  if (!SHOTS || t.passed) return;
  for (const project of ["door-test-1", "door-test-2"]) {
    const { stdout } = run("docker", ["compose", "-p", project, "logs", "--no-color"]);
    if (stdout) writeFileSync(join(SHOTS, `failed-${t.name.replace(/\W+/g, "-").slice(0, 60)}-${project}.log`), stdout);
  }
  for (const { page, name, unloaded } of people) {
    if (page.isClosed()) continue;
    const file = join(SHOTS, `failed-${t.name.replace(/\W+/g, "-").slice(0, 60)}-${name}`);
    await page.screenshot({ path: `${file}.png` }).catch(() => {});
    writeFileSync(`${file}.html`, `<!-- ${page.url()}\n${unloaded.join("\n")} -->\n${await page.content().catch(String)}`);
  }
});

test("a value that must be declared and is not stops compose, by its name", options, () => {
  const all = { DOOR_HOST: HOST, DOOR_CERTIFICATE: join(work, "cert.pem"), DOOR_CERTIFICATE_KEY: join(work, "key.pem"), DOOR_DATA_FILES: join(work, "data") };
  const config = (declared) => {
    writeFileSync(join(work, "some.env"), Object.entries(declared).map(([key, value]) => `${key}=${value}\n`).join(""));
    return run("docker", ["compose", "--env-file", join(work, "some.env"), "-f", join(ROOT, "compose.yml"), "config"],
      { env: { PATH: process.env.PATH, HOME: process.env.HOME } });
  };
  assert.equal(config(all).status, 0, config(all).stderr);
  for (const name of Object.keys(all)) {
    const done = config(Object.fromEntries(Object.entries(all).filter(([key]) => key !== name)));
    assert.notEqual(done.status, 0, name);
    assert.match(done.stderr, new RegExp(`${name} is not declared`));
  }
  const google = config({ ...all, DOOR_GOOGLE_CLIENT_ID: GOOGLE_ID });
  assert.notEqual(google.status, 0);
  assert.match(google.stderr, /DOOR_GOOGLE_SECRET is not declared/);
});

describe("the door as it comes, nothing more declared than it must be", options, () => {
  const guest = "guest@example.org";
  const ACCOUNT = ["account-console", `${REALM}/account/`];
  let at, mail, first;
  before(async () => {
    if (!LIVE) return;
    at = door("door-test-1", {});
    at.remove();
    await at.open();
    first = await person();
  });
  after(async () => { mail?.close(); await first?.context.close(); at?.remove(); });

  test("the page offers a passkey and nothing else", async () => {
    await start(first, {}, ACCOUNT);
    await seesSignIn(first.page);
    for (const none of ["input[type=password]", "#username", "#kc-social-providers", "#door-google-note", "#kc-registration", "#try-another-way"])
      assert.equal(await first.page.locator(none).count(), 0, none);
    await look(first, "sign-in-as-it-comes-en");
  });

  test("a password is refused at the page and for a token", async () => {
    await start(first, {}, ACCOUNT);
    const action = await first.page.locator("#webauth").getAttribute("action");
    await first.page.evaluate((url) => {
      const form = Object.assign(document.createElement("form"), { method: "post", action: url });
      for (const [name, value] of [["username", "guest@example.org"], ["password", "guest"]]) form.append(Object.assign(document.createElement("input"), { name, value }));
      document.body.append(form);
      form.submit();
    }, action);
    await first.page.waitForLoadState();
    assert.equal(new URL(first.page.url()).searchParams.has("code"), false);
    assert.equal(await first.page.locator("input[type=password], #registerWebAuthn").count(), 0);
    for (const client of ["admin-cli", "account-console", "app"]) {
      const answer = await ask(`${REALM}/protocol/openid-connect/token`, { form: { grant_type: "password", client_id: client, username: guest, password: "guest" } });
      assert.ok([400, 401, 403].includes(answer.status), `${client}: ${answer.status}`);
      assert.doesNotMatch(answer.text, /access_token/);
    }
  });

  test("no administration, no first administrator, no client that registers itself, no plain http", async () => {
    for (const path of ["/admin/", "/admin/master/console/", "/admin/realms", "/admin/realms/door/users"])
      assert.equal((await ask(`${BASE}${path}`)).status, 404, path);
    const front = await ask(`${BASE}/`);
    assert.doesNotMatch(front.text, /<input|<form/i, "the welcome page offers to make an administrator");
    const self = await ask(`${REALM}/clients-registrations/default`, { json: { clientId: "thief", redirectUris: ["https://thief.example/"] } });
    assert.ok([401, 403].includes(self.status), `${self.status} ${self.text}`);
    const plain = await new Promise((done) => {
      let text = "";
      const socket = net.connect(Number(PORT), "127.0.0.1", () => socket.write(`GET /realms/door HTTP/1.1\r\nHost: ${HOST}\r\nConnection: close\r\n\r\n`));
      socket.on("data", (part) => { text += part.toString("latin1"); }).on("error", () => done(text)).on("close", () => done(text));
    });
    assert.doesNotMatch(plain, /^HTTP\/1\.1 (200|30\d)/);
  });

  test("the container runs without root, capabilities or a writable root", () => {
    const [held] = JSON.parse(must("docker", ["inspect", "door-test-1-door-1"]));
    assert.equal(held.HostConfig.ReadonlyRootfs, true);
    assert.deepEqual(held.HostConfig.PortBindings, { "8443/tcp": [{ HostIp: "127.0.0.1", HostPort: PORT }] });
    const status = at.compose("exec", "-T", "door", "bash", "-c", "cat /proc/1/status; touch /opt/keycloak/bin/x /x 2>&1 || true");
    assert.match(status, /Uid:\t[1-9]\d*/);
    for (const line of [/CapPrm:\t0+\n/, /CapBnd:\t0+\n/, /NoNewPrivs:\t1/, /Read-only file system/]) assert.match(status, line);
  });

  test("the database: no way to it from this computer, no word without TLS, and its password nowhere to be read", () => {
    const [held] = JSON.parse(must("docker", ["inspect", "door-test-1-data-1"]));
    assert.deepEqual([held.HostConfig.ReadonlyRootfs, held.HostConfig.PortBindings, Object.keys(held.NetworkSettings.Networks)], [true, {}, ["door-test-1_data"]]);
    assert.equal(JSON.parse(must("docker", ["network", "inspect", "door-test-1_data"]))[0].Internal, true);
    const status = at.compose("exec", "-T", "data", "cat", "/proc/1/status");
    for (const line of [/Uid:\t[1-9]\d*/, /CapPrm:\t0+\n/, /CapBnd:\t0+\n/, /NoNewPrivs:\t1/]) assert.match(status, line);
    const ask = (text) => at.compose("exec", "-T", "data", "psql", "-U", "postgres", "-d", "door", "-Atc", text).trim();
    assert.match(ask("select count(*) > 0, bool_and(ssl), min(version) from pg_stat_ssl join pg_stat_activity using (pid) where usename = 'door'"), /^t\|t\|TLSv1\.3$/);
    assert.equal(ask("select rolsuper or rolcreaterole or rolcreatedb from pg_roles where rolname = 'door'"), "f");
    const knock = (user, mode) => at.compose("exec", "-T", "data", "bash", "-c",
      `PGPASSWORD=$(cat /run/secrets/password) psql "host=127.0.0.1 user=${user} dbname=door sslmode=${mode}" -Atc "select 'in'" 2>&1 || true`);
    assert.match(knock("door", "disable"), /no pg_hba\.conf entry .*no encryption/);
    assert.match(knock("postgres", "require"), /no pg_hba\.conf entry/);
    assert.match(knock("door", "require"), /^in$/m);
    // From inside the container too: only the user the database runs as.
    const inside = (user, role) => at.compose("exec", "-T", "--user", user, "data", "bash", "-c", `id -un; psql -U ${role} -d door -Atc "select 'in'" 2>&1 || true`);
    assert.match(inside("postgres:1000", "postgres"), /^postgres\nin$/m);
    assert.match(inside("daemon", "postgres"), /^daemon\n[^]*Peer authentication failed for user "postgres"/);
    assert.match(inside("daemon", "door"), /^daemon\n[^]*no pg_hba\.conf entry/);
    const password = readFileSync(join(work, "data/password"), "utf8").trim();
    assert.equal(password.length, 64);
    assert.equal((must("docker", ["inspect", "door-test-1-door-1", "door-test-1-data-1"]) + at.logs()).includes(password), false);
  });

  test("the operator lets the first person in: a letter with a link, and a passkey behind it", async () => {
    mail = await mailbox();
    await at.desk(async () => {
      at.kcadm("update", "realms/door", "-s", "smtpServer.host=mail.localhost", "-s", `smtpServer.port=${mail.port}`,
        "-s", "smtpServer.ssl=true", "-s", "smtpServer.from=door@example.org");
      at.kcadm("create", "users", "-r", "door", "-s", `email=${guest}`, "-s", "enabled=true");
      at.kcadm("create", "users", "-r", "door", "-s", "email=unfinished@example.org", "-s", "enabled=true");
      const [one] = JSON.parse(at.kcadm("get", "users", "-r", "door", "-q", `email=${guest}`));
      await at.kcadmWaiting("update", `users/${one.id}/execute-actions-email`, "-r", "door", "-b", '["webauthn-register-passwordless"]');
      standIn(at, [guest, "unfinished@example.org", "stranger@example.org"], false);
      // Google declared later, with the command of the install page: what was set for it before stays.
      at.kcadm("update", "identity-provider/instances/google", "-r", "door", "-s", "enabled=true", "-s", `config.clientId=${GOOGLE_ID}`);
      const google = JSON.parse(at.kcadm("get", "identity-provider/instances/google", "-r", "door"));
      assert.deepEqual([google.enabled, google.trustEmail, google.storeToken, google.config.clientId, google.config.clientSecret, google.config.defaultScope],
        [true, false, false, GOOGLE_ID, "${vault.google}", "openid email"]);
    });
    assert.equal(mail.letters.length, 1);
    const link = mail.letters[0].match(/https:\/\/\S+action-token\S+/)[0].replaceAll("&amp;", "&").replace(/["<>].*$/, "");
    await first.page.goto(link);
    await look(first, "invited-en");
    await first.page.locator("#kc-info-message a").click();
    await press(first.page, "#registerWebAuthn");
    await first.page.locator("#registerWebAuthn").waitFor({ state: "detached" });
    assert.deepEqual((await first.keys()).map((key) => [key.rpId, key.isResidentCredential]), [[HOST, true]]);
    await first.context.clearCookies();
    await start(first, {}, ACCOUNT);
    await press(first.page, signInButton(first.page));
    assert.equal((await claims(first)).preferred_username, guest);
    await first.context.clearCookies();
    await start(first, {}, ACCOUNT);
    await first.page.locator("#social-google").waitFor();
  });

  test("the operator is gone after the work: no administration, no account left in it", async () => {
    assert.equal((await ask(`${BASE}/admin/realms`)).status, 404);
    const answer = await ask(`${BASE}/realms/master/protocol/openid-connect/token`, { form: { grant_type: "password", client_id: "admin-cli", username: "desk", password: DESK_WORD } });
    assert.deepEqual([answer.status, JSON.parse(answer.text).error], [400, "invalid_grant"]);
  });

  test("a stranger from outside does not come in, and no account is made for them", async (t) => {
    for (const [language, words] of [["en-GB", "There is no account here"], ["de-DE", "gibt es hier noch kein Konto"]]) {
      const stranger = await person({ language });
      await comeFromOutside(stranger, "stranger@example.org", ACCOUNT);
      await stranger.page.getByText(words).waitFor();
      t.diagnostic(`told: ${await told(stranger.page)}`);
      await look(stranger, `unknown-from-outside-${language.slice(0, 2)}`);
      await start(stranger, {}, ACCOUNT);
      await seesSignIn(stranger.page);
      await stranger.context.close();
    }
  });

  test("the thief: the same e-mail address outside does not open the account, finished or not", async (t) => {
    for (const email of [guest, "unfinished@example.org"]) {
      const thief = await person();
      await comeFromOutside(thief, email, ACCOUNT);
      await thief.page.locator("#linkAccount").click();
      await thief.page.waitForLoadState();
      assert.equal(await thief.page.locator("#registerWebAuthn").count(), 0, `${email}: the thief may make a key`);
      if (await signInButton(thief.page).count()) await press(thief.page, signInButton(thief.page));
      await pause(1500);
      t.diagnostic(`${email}, told: ${await told(thief.page)}`);
      await start(thief, {}, ACCOUNT);
      await seesSignIn(thief.page);
      assert.equal(new URL(thief.page.url()).searchParams.has("code"), false, email);
      await thief.context.close();
    }
    assert.deepEqual([at.held(guest), at.held("unfinished@example.org"), at.query("select count(*) from federated_identity"), at.of("unfinished@example.org", "offline_user_session")],
      ["webauthn-passwordless", "", "0", "0"]);
  });

  test("Keycloak's log holds no password, no key and no letter", () => {
    const all = at.logs();
    assert.ok(all.length > 1000, "there is a log to look into");
    for (const one of [DESK_WORD, OUTSIDE_SECRET]) assert.equal(all.includes(one), false);
    assert.doesNotMatch(all, /BEGIN (EC )?PRIVATE KEY|action-token\?key=/);
  });
});

describe("the door with everything declared", options, () => {
  const resident = "person@example.org";
  let at, owner, sub;
  before(async () => {
    if (!LIVE) return;
    at = door("door-test-2", { DOOR_NAME: "Test house", DOOR_NEW_PEOPLE: "true", DOOR_APP_REDIRECT: APP,
      DOOR_GOOGLE_CLIENT_ID: GOOGLE_ID, DOOR_GOOGLE_SECRET: join(work, "google-secret") });
    at.remove();
    await at.open();
    owner = await person();
  });
  after(async () => { await owner?.context.close(); at?.remove(); });

  test("every page before the sign-in, in English and German, light and dark, wide and narrow", async () => {
    for (const [language, words] of [["en-GB", "Create a passkey"], ["de-DE", "Passkey anlegen"]]) {
      const me = await person({ language });
      const tag = language.slice(0, 2);
      await start(me);
      assert.equal(await me.page.locator("html").getAttribute("lang"), tag);
      await look(me, `sign-in-${tag}`);
      await me.page.locator("#kc-registration a").click();
      assert.equal(await me.page.locator("input[type=password]").count(), 0);
      await look(me, `new-person-${tag}`);
      await me.page.locator("#email").fill(`look-${tag}@example.org`);
      await me.page.locator("#kc-register-form input[type=submit]").click();
      assert.equal((await me.page.locator("#registerWebAuthn").innerText()).trim(), words);
      await me.page.locator("#door-second-key").waitFor();
      await look(me, `new-passkey-${tag}`);
      assert.deepEqual([...me.outside], []);
      await me.context.close();
    }
  });

  test("a new person makes a passkey and comes back with it", async () => {
    const made = await register(owner, resident);
    sub = made.sub;
    assert.equal(made.preferred_username, resident);
    assert.equal(made.email_verified, false);
    await owner.context.clearCookies();
    assert.equal(await isIn(owner), null);
    await press(owner.page, signInButton(owner.page));
    assert.equal((await claims(owner)).sub, sub);
  });

  test("a second passkey on another device: a name used before is refused in plain words, another one works, and it lets the same person in", async (t) => {
    // The first device is not at hand: only the second one is here, and it knows nothing yet.
    const [first] = await owner.keys();
    await owner.cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: owner.authenticator });
    const second = await owner.device("usb");
    try {
      // First they type the name their first passkey has: a plain word, and a way on. In German, then in English.
      owner.naming = owner.suggested[0];
      for (const [language, words] of [["de", "Sie haben schon einen Passkey mit diesem Namen."], ["en", "You already have a passkey with this name."]]) {
        await start(owner, { kc_action: "webauthn-register-passwordless" });
        await speak(owner, language);
        await press(owner.page, "#registerWebAuthn");
        await owner.page.locator("#kc-try-again").waitFor();
        t.diagnostic(`told: ${await told(owner.page)}`);
        assert.ok((await told(owner.page)).includes(words), words);
        await look(owner, `same-name-${language}`);
      }
      // Then they try again on that page and take the suggested name, which is another than the first.
      owner.naming = undefined;
      await owner.page.locator("#kc-try-again").click();
      await press(owner.page, "#registerWebAuthn");
      await claims(owner);
      const name = owner.suggested.at(-1);
      assert.match(name, /^My passkey \d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/);
      assert.notEqual(name, owner.suggested[0]);
      assert.equal((await owner.keys(second)).length, 1);
      await owner.context.clearCookies();
      await start(owner);
      await press(owner.page, signInButton(owner.page));
      assert.equal((await claims(owner)).sub, sub);
    } finally {
      // And back to the first one, with the key it had, whatever happened: the tests below are about other things.
      owner.naming = undefined;
      await owner.cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: second });
      owner.authenticator = await owner.device();
      await owner.cdp.send("WebAuthn.addCredential", { authenticatorId: owner.authenticator, credential: first });
    }
  });

  test("a key made for this name works at no other: not in the browser, and not when its answer is carried over", async (t) => {
    const elsewhere = "https://door-login.localhost/";
    const page = await owner.context.newPage();
    const cdp = await owner.context.newCDPSession(page);
    await page.route(`${elsewhere}**`, (route) => route.fulfill({ contentType: "text/html", body: "<title>looks the same</title>" }));
    await page.goto(elsewhere);
    await cdp.send("WebAuthn.enable");
    const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", transport: "internal", hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
    const [key] = await owner.keys();
    await cdp.send("WebAuthn.addCredential", { authenticatorId, credential: { ...key, isResidentCredential: true } });
    const tryFor = (rpId) => page.evaluate((id) => navigator.credentials.get({ publicKey: { challenge: new Uint8Array(32), rpId: id, userVerification: "required", timeout: 3000 } })
      .then(() => "signed", (error) => error.name), rpId);
    assert.equal(await tryFor(HOST), "SecurityError");
    assert.equal(await tryFor("door-login.localhost"), "NotAllowedError");
    await page.close();

    await owner.context.clearCookies();
    for (const wrong of [{ origin: "https://door-login.localhost" }, { rpId: "door-login.localhost" }, { flags: 0x01 }]) {
      await start(owner);
      await forge(owner.page, key, wrong);
      t.diagnostic(`${JSON.stringify(wrong)}, told: ${await told(owner.page)}`);
      assert.equal(await owner.page.locator("#kc-try-again").count(), 1, JSON.stringify(wrong));
      assert.equal(await isIn(owner), null, JSON.stringify(wrong));
    }
    // The same hand-made answer with nothing wrong in it is taken: the three above failed for their reason.
    await start(owner);
    await forge(owner.page, key);
    assert.equal((await claims(owner)).sub, sub);
    // Keycloak keeps the counter of that answer, 1000 ahead: the person's own device now looks like a copy, and is refused.
    await owner.context.clearCookies();
    await start(owner);
    await press(owner.page, signInButton(owner.page));
    await owner.page.locator("#kc-try-again").waitFor();
    assert.match(at.logs(), /Malicious counter value is detected/);
    assert.equal(await isIn(owner), null, "a key whose counter went back");
    // The device goes on from there, for the tests below.
    await owner.cdp.send("WebAuthn.removeCredential", { authenticatorId: owner.authenticator, credentialId: key.credentialId });
    await owner.cdp.send("WebAuthn.addCredential", { authenticatorId: owner.authenticator, credential: { ...key, signCount: key.signCount + 1000 } });
  });

  test("a device that does not check the person does not get in", async () => {
    for (const language of ["en-GB", "de-DE"]) {
      const careless = await person({ language, verified: false });
      await start(careless);
      await press(careless.page, signInButton(careless.page));
      await careless.page.locator("#kc-try-again").waitFor();
      await look(careless, `passkey-refused-${language.slice(0, 2)}`);
      await careless.context.close();
    }
  });

  test("the application gets a code only with PKCE and only at its one address", async () => {
    const wrong = await ask(request({}, "app", `${APP}/more`).url);
    assert.equal(wrong.status, 400);
    const bare = await ask(request({ code_challenge: null, code_challenge_method: null }, ...APP_CLIENT).url);
    assert.match(bare.headers.location ?? "", /error=invalid_request/);
    const implicit = await ask(request({ response_type: "token" }, ...APP_CLIENT).url);
    assert.match(implicit.headers.location ?? "", /error=unauthorized_client/);
  });

  test("Google's button leads to Google with what was declared, and the secret stays in its file", async () => {
    const me = await person();
    await start(me);
    await me.page.locator("#door-google-note").waitFor();
    assert.match(await me.page.locator("#social-google").innerText(), /Sign in with Google/);
    await me.page.locator("#social-google").click();
    for (let left = 50; !me.outside.size && left > 0; left--) await pause(200);
    const asked = new URL([...me.outside][0]);
    assert.equal(asked.origin, "https://accounts.google.com");
    const sent = Object.fromEntries(asked.searchParams);
    assert.equal(sent.client_id, GOOGLE_ID);
    assert.equal(sent.redirect_uri, `${REALM}/broker/google/endpoint`);
    assert.deepEqual(sent.scope.split(" ").sort(), ["email", "openid"]);
    assert.equal(sent.code_challenge_method, "S256");
    assert.doesNotMatch(must("docker", ["inspect", "door-test-2-door-1"]) + at.logs(), new RegExp(GOOGLE_SECRET));
    await me.context.close();
  });

  test("the operator adds the stand-in for an outside provider", async () => {
    await at.desk(async () => standIn(at, [resident, "new@example.org"], true));
  });

  test("the thief: neither the same e-mail address nor a key of their own opens the account", async (t) => {
    const german = await person({ language: "de-DE" });
    await comeFromOutside(german, resident);
    await german.page.locator("#linkAccount").waitFor();
    await look(german, "known-from-outside-de");
    await german.context.close();
    const thief = await person();
    const own = (await register(thief, "thief@example.org")).sub;
    const [key] = await thief.keys();
    await thief.context.clearCookies();
    await comeFromOutside(thief, resident);
    await look(thief, "known-from-outside-en");
    await thief.page.locator("#linkAccount").click();
    await seesSignIn(thief.page);
    assert.equal(await thief.page.locator("#kc-social-providers").count(), 0, "somebody is known now: no other way in");
    await forge(thief.page, key);
    t.diagnostic(`told: ${await told(thief.page)}`);
    assert.equal(await thief.page.locator("#kc-try-again").count(), 1);
    assert.equal(await isIn(thief), null);
    // Nothing was joined: outside is asked again, and the question comes again.
    await comeFromOutside(thief, resident);
    await thief.page.locator("#linkAccount").waitFor();
    assert.notEqual(own, sub);
    await thief.context.close();
  });

  test("the person themself joins the two with their passkey, and then either way leads to the one account", async () => {
    await owner.context.clearCookies();
    await comeFromOutside(owner, resident);
    await owner.page.locator("#linkAccount").click();
    await press(owner.page, signInButton(owner.page));
    assert.equal((await claims(owner)).sub, sub);
    await owner.context.clearCookies();
    await comeFromOutside(owner, resident);
    assert.equal((await claims(owner)).sub, sub);
  });

  test("a new person from outside makes a passkey too, and only the e-mail address is kept of them", async () => {
    const fresh = await person({ language: "de-DE" });
    await comeFromOutside(fresh, "new@example.org");
    await press(fresh.page, "#registerWebAuthn");
    const said = await claims(fresh);
    assert.equal(said.email, "new@example.org");
    assert.deepEqual([said.name, said.given_name, said.family_name].filter(Boolean), []);
    await fresh.context.close();
  });

  test("the data is copied and brought back with the commands of the install page: after a loss, after an update that changed it, and never by a broken copy", async () => {
    const [copy, back] = [commands("INSTALL.md", "**Copy.**"), commands("INSTALL.md", "**Back from the copy**")];
    const typed = (text) => { const done = at.type(text); assert.equal(done.status, 0, `${text}\n${done.stdout}\n${done.stderr}`); };
    const comesIn = async () => {
      await at.answers();
      await owner.context.clearCookies();
      await start(owner);
      await press(owner.page, signInButton(owner.page));
      assert.equal((await claims(owner)).sub, sub);
    };
    typed(copy);
    // Lost: another computer, or a disk that died.
    at.compose("down", "--volumes");
    typed(back);
    await comesIn();
    // A newer Keycloak adds tables, and they hold on to the old ones: the copy knows nothing of them.
    at.query("create table newer_feature(id varchar(36) primary key, realm_id varchar(36) references realm(id)); alter table newer_feature owner to door");
    typed(back);
    assert.equal(at.query("select count(*) from pg_tables where tablename = 'newer_feature'"), "0", "what the newer version added is gone");
    await comesIn();
    // A copy that broke off or is none: what is there stays.
    const kept = join(work, "private/copy.sql"), whole = readFileSync(kept);
    writeFileSync(kept, `${whole.subarray(0, whole.length / 2)}\nthis is no SQL;\n`);
    at.type(back);
    writeFileSync(kept, whole);
    await comesIn();
  });

  test("the operator closes the door to new people and allows recovery codes, with the commands of the install page", async () => {
    await at.desk(async () => {
      at.kcadm("update", "realms/door", "-s", "registrationAllowed=false");
      at.kcadm("update", "identity-provider/instances/google", "-r", "door", "-s", "firstBrokerLoginFlowAlias=outside sign-in, new people false");
      at.kcadm("update", "realms/door", "-s", "browserFlow=sign in, recovery codes true");
      at.kcadm("update", "authentication/required-actions/CONFIGURE_RECOVERY_AUTHN_CODES", "-r", "door", "-s", "enabled=true");
    });
    const late = await person({ language: "de-DE" });
    await start(late);
    await late.page.locator("#door-google-note").waitFor();
    assert.equal(await late.page.locator("#social-google").count(), 1);
    assert.equal(await late.page.locator("#kc-registration, input[type=password]").count(), 0);
    await look(late, "sign-in-with-codes-de");
    assert.notEqual((await ask(late.asked.url.replace("/auth?", "/registrations?"))).status, 200);
    await late.context.close();
  });

  test("a recovery code, where the operator allows them", async () => {
    await owner.context.clearCookies();
    await start(owner, { kc_action: "CONFIGURE_RECOVERY_AUTHN_CODES" });
    // Beside the e-mail address the browser offers the passkey by itself, so the page may be gone before the click.
    const codesPage = owner.page.locator("#kcRecoveryCodesConfirmationCheck");
    for (let left = 20; left > 0 && !(await codesPage.count().catch(() => 0)); left--) {
      await signInButton(owner.page).click({ timeout: 1000 }).catch(() => {});
      await pause(500);
    }
    await codesPage.waitFor();
    await speak(owner, "de");
    await look(owner, "recovery-codes-de");
    await speak(owner, "en");
    const codes = (await owner.page.locator("#kc-recovery-codes-list li").allInnerTexts()).map((one) => one.replace(/^\s*\d+[.:]\s*/, "").replace(/\W/g, ""));
    await look(owner, "recovery-codes-en");
    await owner.page.locator("#kcRecoveryCodesConfirmationCheck").check();
    await owner.page.locator("#saveRecoveryAuthnCodesBtn").click();
    assert.equal((await claims(owner)).sub, sub);
    const german = await person({ language: "de-DE" });
    await start(german);
    await insist(german, "de");
    await german.page.locator("#username").fill(resident);
    await german.page.locator("#kc-login").click();
    await german.page.locator("#try-another-way").waitFor();
    await look(german, "after-the-address-de");
    await askForCode(german);
    await look(german, "recovery-code-de");
    await german.context.close();
    const elsewhere = await person();
    await start(elsewhere);
    await insist(elsewhere, "en");
    await look(elsewhere, "sign-in-with-codes-en");
    await elsewhere.page.locator("#username").fill(resident);
    await elsewhere.page.locator("#kc-login").click();
    await elsewhere.page.locator("#try-another-way").waitFor();
    await look(elsewhere, "after-the-address-en");
    await elsewhere.page.locator("#try-another-way").click();
    await look(elsewhere, "another-way-en");
    await askForCode(elsewhere);
    await look(elsewhere, "recovery-code-en");
    await elsewhere.page.locator("#recoveryCodeInput").fill(codes[0]);
    await elsewhere.page.locator("#kc-login").click();
    assert.equal((await claims(elsewhere)).sub, sub);
    await elsewhere.context.close();
  });
});

/** The realm file of 1.0.0: the code stood REQUIRED right behind the name. A door keeps what it was made with, whatever version runs it later. */
function realmOf100() {
  const realm = JSON.parse(readFileSync(join(ROOT, "realm/door-realm.json"), "utf8")), flows = realm.authenticationFlows;
  const within = (alias) => flows.find((one) => one.alias === alias).authenticationExecutions.filter((one) => one.authenticatorFlow)
    .flatMap((one) => [one.flowAlias, ...within(one.flowAlias)]);
  const gone = new Set(within("name and recovery code"));
  realm.authenticationFlows = flows.filter((one) => !gone.has(one.alias));
  flows.find((one) => one.alias === "name and recovery code").authenticationExecutions = ["auth-username-form", "auth-recovery-authn-code-form"]
    .map((authenticator, at) => ({ authenticator, authenticatorFlow: false, requirement: "REQUIRED", priority: 10 * (at + 1) }));
  realm.authenticatorConfig = [];
  const file = join(work, "realm-of-1.0.0.json");
  writeFileSync(file, JSON.stringify(realm), { mode: 0o644 });
  return file;
}

let madeNew;   // the steps of a sign-in with codes, in a door made by this version
for (const [name, old, first] of [["on before the first start", false, true], ["switched on later", false, false],
  ["on before the first start, in a door 1.0.0 made, repaired", true, true], ["switched on later, in a door 1.0.0 made, repaired", true, false]]) {
  describe(`recovery codes ${name}`, options, () => {
    const [keyed, bare, coded, robbed] = ["keyed", "bare", "coded", "robbed"].map((one) => `${one}@example.org`);
    const works = (text) => { const done = at.type(text); assert.equal(done.status, 0, `${text}\n${done.stdout}\n${done.stderr}`); return done.stdout; };
    const proofs = () => at.query("select u.email, c.id, c.type, md5(c.secret_data || c.credential_data) from user_entity u join realm r on r.id = u.realm_id and r.name = 'door' join credential c on c.user_id = u.id order by 1, 3");
    let at, me, sub, codes, had, robber, stolen;   // `had`: somebody with a passkey and codes from before the repair
    before(async () => {
      if (!LIVE) return;
      at = door("door-test-1", { DOOR_NEW_PEOPLE: "true", DOOR_APP_REDIRECT: APP, DOOR_RECOVERY_CODES: String(first) }, old ? realmOf100() : undefined);
      at.remove();
      await at.open();
      me = await person();
      sub = (await register(me, keyed)).sub;
      await giveUp(bare);
      if (old && first) {
        had = await person();
        had.sub = (await register(had, coded)).sub;
        had.codes = await makeCodes(had);
        await keepCodes(had);
        await claims(had);
        // The hole the repair is for: without it these tests would prove nothing.
        const owner = await person();
        await register(owner, robbed);
        await owner.context.close();
        robber = await person();
        await typeAddress(robber, robbed);
        stolen = await codesShown(robber);
        await keepCodes(robber);
        assert.equal((await claims(robber)).preferred_username, robbed, "1.0.0 lets the thief in");
        await start(robber, { kc_action: "webauthn-register-passwordless" });
        await press(robber.page, "#registerWebAuthn");
        assert.equal((await claims(robber)).preferred_username, robbed);
      }
      if (!old && first) return;
      const before_ = proofs();
      await at.desk(async () => {
        if (old) {
          const repair = commands("CHANGELOG.md", "### Repair a door first started with 1.0.0");
          // Where the tool is not signed in, or `set -e` has no hold because more follows, the repair must not call the door repaired.
          const nobody = at.type(`kc() { docker compose exec -T desk /opt/keycloak/bin/kcadm.sh "$@" --config /tmp/nobody.config; }\n{ ${repair}} && true`);
          assert.equal(nobody.status, 1, nobody.stdout);
          assert.match(nobody.stdout, /^Not repaired/);
          assert.match(works(repair), /^Repaired\.$/m);
          assert.match(works(repair), /repaired already/, "typed twice");
        }
        else assert.equal(works(commands("CHANGELOG.md", "### Repair a door first started with 1.0.0")), "This door is repaired already.\n");
        if (!first) works(commands("INSTALL.md", "**Recovery codes** are off."));
      });
      assert.equal(proofs(), before_, "everybody keeps their passkeys and codes");
    });
    after(async () => { for (const one of [me, had, robber]) await one?.context.close(); at?.remove(); });

    for (const [email, who] of [[keyed, "a passkey and no codes"], [bare, "neither a passkey nor codes"]]) {
      test(`the address alone is refused, for somebody with ${who}`, async (t) => {
        const { thief, key } = await stranger(`thief-of-${email}`);
        const before_ = at.state(email);
        const nothing = async (after) => {
          t.diagnostic(`after ${after}, told: ${(await told(thief.page).catch(() => thief.page.url())).slice(0, 160)}`);
          assert.equal(await thief.page.locator("#saveRecoveryAuthnCodesBtn, #registerWebAuthn").count(), 0, `after ${after} the thief may make codes or a key`);
          assert.equal(thief.code, null, `after ${after} the thief is in`);
        };
        await typeAddress(thief, email);
        await nothing("the address");
        if (await signInButton(thief.page).count()) {
          await forge(thief.page, key);
          await nothing("the key of another account");
        }
        await typeAddress(thief, email);
        if (await thief.page.locator("#try-another-way").count()) {
          await thief.page.locator("#try-another-way").click();
          await pause(1000);
          await nothing("another way");
          assert.equal(await thief.page.getByText(/recovery/i).count(), 0, "there are no codes, and none are offered");
        }
        assert.equal(await isIn(thief), null);
        assert.deepEqual(at.state(email), before_);
        await thief.context.close();
      });
    }

    test("a passkey is enough for somebody without codes: nobody is made to make some", async () => {
      for (const how of [start, (one) => typeAddress(one, keyed)]) {
        await me.context.clearCookies();
        await how(me);
        await usePasskey(me);
        assert.equal((await claims(me)).sub, sub);
      }
      assert.equal(at.held(keyed), "webauthn-passwordless");
    });

    test("a passkey is enough for somebody with codes: they are not asked for one", async () => {
      codes = await makeCodes(me);
      await keepCodes(me);
      assert.equal((await claims(me)).sub, sub);
      assert.equal(at.held(keyed), "recovery-authn-codes webauthn-passwordless");
      for (const how of [start, (one) => typeAddress(one, keyed)]) {
        await me.context.clearCookies();
        await how(me);
        await usePasskey(me);
        assert.equal((await claims(me)).sub, sub);
      }
    });

    const comeWithCode = async (one, email, code) => {
      await one.context.clearCookies();
      await typeAddress(one, email);
      await askForCode(one);
      await one.page.locator("#recoveryCodeInput").fill(code);
      const answer = one.page.waitForResponse((page) => page.request().method() === "POST" && page.url().includes("/login-actions/"));
      await one.page.locator("#kc-login").click();
      await answer;
      await pause(1000);
    };
    test("the address and a code: a wrong one is refused, a valid one lets its person in, and the same one is refused after that", async () => {
      const elsewhere = await person();
      for (const [which, code] of [["wrong", "WRNG00000000"], ["valid", codes?.[0]], ["used", codes?.[0]]]) {
        const before_ = at.state(keyed);
        await comeWithCode(elsewhere, keyed, code);
        if (which === "valid") { assert.equal((await claims(elsewhere)).sub, sub); continue; }
        assert.equal(elsewhere.code, null, which);
        assert.equal(await elsewhere.page.locator("#recoveryCodeInput").count(), 1, `${which}: asked again`);
        assert.equal(await isIn(elsewhere), null, which);
        assert.deepEqual(at.state(keyed), before_, which);
      }
      await elsewhere.context.close();
    });

    if (old && first) test("passkeys and codes from before the repair still open the door", async () => {
      await had.context.clearCookies();
      await start(had);
      await usePasskey(had);
      assert.equal((await claims(had)).sub, had.sub);
      const elsewhere = await person();
      await comeWithCode(elsewhere, coded, had.codes[0]);
      assert.equal((await claims(elsewhere)).sub, had.sub);
      await elsewhere.context.close();
    });

    if (old && first) test("so does what a thief made, until the operator finds it and takes it away: then nothing of theirs is left", async () => {
      assert.equal((await isIn(robber))?.preferred_username, robbed, "the thief's session outlives the repair");
      await robber.context.clearCookies();
      await start(robber);
      await usePasskey(robber);
      assert.equal((await claims(robber)).preferred_username, robbed, "their passkey does");
      const again = await person();
      await comeWithCode(again, robbed, stolen[0]);
      assert.equal((await claims(again)).preferred_username, robbed, "their codes do");
      const theirs = at.query(`select u.id, c.id from user_entity u join credential c on c.user_id = u.id where u.email = '${robbed}' order by c.created_date offset 1`).split("\n").map((row) => row.split("|"));
      assert.equal(theirs.length, 2, "codes and a passkey beside the owner's own");
      const look = () => {
        const [proofs, events, sessions] = ["Every passkey and every list of codes", "What was made, removed or joined", "Who is signed in, since when", "Which outside accounts are joined"].map((place) => works(commands("CHANGELOG.md", place)));
        for (const one of theirs.flat()) assert.ok(proofs.includes(one), `${one} is not in the list\n${proofs}`);
        for (const kind of ["recovery-authn-codes", "webauthn-passwordless"]) assert.match(events, new RegExp(`${robbed} +\\| UPDATE_CREDENTIAL +\\| ${kind}`));
        assert.ok(sessions.includes(robbed), sessions);
      };
      look();
      const [proof] = commands("CHANGELOG.md", "**Take away, all in one visit to the desk.**").split("\n"), [one, all] = commands("CHANGELOG.md", "Then, before you open the door again, end the sessions").split("\n");
      await at.desk(async () => {
        look();
        for (const [id, key] of theirs) works(proof.replace("THE-ID", id).replace("THE-KEYS-ID", key));
        works(one.replace("THE-ID", theirs[0][0]));
        assert.deepEqual([at.of(robbed, "offline_user_session"), Number(at.of(coded, "offline_user_session")) > 0], ["0", true], "one person signed out");
        works(all);
        assert.equal(at.of(coded, "offline_user_session"), "0", "everybody signed out");
      });
      assert.deepEqual(at.state(robbed), { holds: "webauthn-passwordless", joined: "0", sessions: "0" });
      assert.equal(at.held(coded), "recovery-authn-codes webauthn-passwordless", "the others keep theirs");
      for (const how of [start, (one) => typeAddress(one, robbed)]) {
        await how(robber);
        await usePasskey(robber);
        assert.equal(await robber.page.locator("#recoveryCodeInput, #saveRecoveryAuthnCodesBtn, #registerWebAuthn").count(), 0);
        assert.equal(robber.code, null);
      }
      await again.context.close();
    });

    test("the steps of a sign-in are the same in a new door and in a repaired one", () => {
      const steps = at.query(`with recursive tree as (select f.id, f.alias::text as path from authentication_flow f join realm r on r.id = f.realm_id where r.name = 'door' and f.alias = 'sign in, recovery codes true'
        union all select c.id, tree.path || ' > ' || c.alias from tree join authentication_execution e on e.flow_id = tree.id join authentication_flow c on c.id = e.auth_flow_id)
        select tree.path, e.authenticator, e.requirement, e.authenticator_flow, (select string_agg(x.name || '=' || x.value, ' ' order by x.name) from authenticator_config_entry x where x.authenticator_id = e.auth_config)
        from tree join authentication_execution e on e.flow_id = tree.id order by tree.path, e.priority`);
      madeNew ??= steps;
      assert.ok(steps.split("\n").length >= 8, steps);
      assert.equal(steps, madeNew);
    });
  });
}

describe("coming from outside, judged by what is there afterwards", options, () => {
  // The provider is a second realm of this Keycloak, in Google's place. Google itself is not asked by any test.
  const own = {};
  let at;
  before(async () => {
    if (!LIVE) return;
    at = door("door-test-1", { DOOR_NEW_PEOPLE: "true", DOOR_APP_REDIRECT: APP });
    at.remove();
    await at.open();
    for (const round of ["false", "true"]) {
      own[round] = await person();
      own[round].sub = (await register(own[round], `keyed-${round}@example.org`)).sub;
      await giveUp(`bare-${round}@example.org`);
      own[`coded-${round}`] = await person();
      await register(own[`coded-${round}`], `coded-${round}@example.org`);
    }
    await at.desk(async () => {
      at.kcadm("update", "authentication/required-actions/CONFIGURE_RECOVERY_AUTHN_CODES", "-r", "door", "-s", "enabled=true");
      standIn(at, ["false", "true"].flatMap((round) => ["keyed", "bare", "coded", "unknown"].map((who) => `${who}-${round}@example.org`)), false);
    });
    for (const round of ["false", "true"]) {
      await own[`coded-${round}`].context.clearCookies();
      await makeCodes(own[`coded-${round}`]);
      await keepCodes(own[`coded-${round}`]);
      await claims(own[`coded-${round}`]);
    }
  });
  after(async () => { for (const one of Object.values(own)) await one.context.close(); at?.remove(); });

  for (const round of ["false", "true"]) test(`new people let in: ${round}. Only the person's own passkey opens an account that is there`, async (t) => {
    await at.desk(async () => {
      at.kcadm("update", "identity-provider/instances/outside", "-r", "door", "-s", `firstBrokerLoginFlowAlias=outside sign-in, new people ${round}`);
      // Somebody with codes and no passkey: the lost key was removed.
      const [{ id }] = JSON.parse(at.kcadm("get", "users", "-r", "door", "-q", `email=coded-${round}@example.org`));
      for (const one of JSON.parse(at.kcadm("get", `users/${id}/credentials`, "-r", "door")))
        if (one.type === "webauthn-passwordless") at.kcadm("delete", `users/${id}/credentials/${one.id}`, "-r", "door");
      at.kcadm("create", "realms/door/logout-all");
      if (round === "false") return;
      // What was joined to somebody in the first round, found and taken away with the commands of the release notes.
      const type = (text) => { const done = at.type(text); assert.equal(done.status, 0, `${text}\n${done.stdout}\n${done.stderr}`); return done.stdout; };
      const joined = type(commands("CHANGELOG.md", "Which outside accounts are joined")).match(/keyed-false@example\.org +\| (\S+) +\| \S+ +\| (\S+)/);
      type(commands("CHANGELOG.md", "**Take away, all in one visit to the desk.**").split("\n")[1].replace("THE-ID", joined[2]).replace("THE-PROVIDER", joined[1]));
      assert.equal(at.of("keyed-false@example.org", "federated_identity"), "0");
    });
    for (const [who, holds] of [["bare", ""], ["coded", "recovery-authn-codes"], ["keyed", "webauthn-passwordless"]]) {
      const email = `${who}-${round}@example.org`;
      const { thief, key } = await stranger(`thief-of-${email}`);
      assert.deepEqual(at.state(email), { holds, joined: "0", sessions: "0" });
      // Twice: what a refused try left joined would let the second one in.
      for (const turn of ["first", "second"]) {
        const nothing = async () => {
          t.diagnostic(`${email}, ${turn} try, told: ${(await told(thief.page)).slice(0, 160)}`);
          assert.equal(await thief.page.locator("#registerWebAuthn, #saveRecoveryAuthnCodesBtn").count(), 0, `${email}: the thief may make a key or codes`);
          assert.equal(thief.code, null, `${email}: the thief is in`);
        };
        await comeFromOutside(thief, email);
        await thief.page.locator("#linkAccount").click();
        await pause(1000);
        await nothing();
        assert.equal(await signInButton(thief.page).count(), who === "keyed" ? 1 : 0, email);
        if (who === "keyed") {
          await forge(thief.page, key);
          await nothing();
        }
        assert.equal(await isIn(thief), null, email);
        assert.deepEqual(at.state(email), { holds, joined: "0", sessions: "0" }, `${email}, ${turn} try`);
      }
      await thief.context.close();
    }
    const me = own[round], email = `keyed-${round}@example.org`;
    await me.context.clearCookies();
    await comeFromOutside(me, email);
    await me.page.locator("#linkAccount").click();
    await usePasskey(me);
    assert.equal((await claims(me)).sub, me.sub);
    assert.deepEqual(at.state(email), { holds: "webauthn-passwordless", joined: "1", sessions: "1" });
    const unknown = await person(), nobody = `unknown-${round}@example.org`;
    await comeFromOutside(unknown, nobody);
    await pause(1000);
    assert.equal(unknown.code, null);
    // Where new people are let in this is one: an account of their own, and a passkey to make before they are in.
    assert.equal(await unknown.page.locator("#registerWebAuthn").count(), round === "true" ? 1 : 0);
    assert.equal(at.query(`select count(*) from user_entity u join realm r on r.id = u.realm_id and r.name = 'door' where u.email = '${nobody}'`), round === "true" ? "1" : "0");
    await unknown.context.close();
  });
});

describe("how long somebody stays, with recovery codes on", options, () => {
  let at, one, all;
  const read = (token) => JSON.parse(Buffer.from(token.split(".")[1], "base64url"));
  const post = async (path, form) => { const answer = await ask(`${REALM}/protocol/openid-connect/${path}`, { form }); return { status: answer.status, ...(answer.text.startsWith("{") ? JSON.parse(answer.text) : {}) }; };
  before(async () => {
    if (!LIVE) return;
    at = door("door-test-1", { DOOR_NEW_PEOPLE: "true", DOOR_APP_REDIRECT: APP, DOOR_RECOVERY_CODES: "true" });
    at.remove();
    await at.open();
    [one, all] = [await person(), await person()];
    await register(one, "one@example.org");
    await register(all, "all@example.org");
  });
  after(async () => { for (const me of [one, all]) await me?.context.close(); at?.remove(); });
  const own = "from client c join realm r on r.id = c.realm_id and r.name = 'door'";

  test("who may ask for a session of a day: Keycloak's own clients may, the application may not", (t) => {
    const scopes = (which) => `coalesce((select string_agg(s.name, ' ' order by s.name) from client_scope_client x join client_scope s on s.id = x.scope_id where x.client_id = c.id and ${which}), '')`;
    const clients = at.query(`select c.client_id, c.enabled, c.public_client, ${scopes("x.default_scope")}, ${scopes("not x.default_scope")} ${own} order by 1`).split("\n").map((row) => row.split("|"));
    for (const [id, enabled, open, always, asked] of clients) t.diagnostic(`${id}: enabled ${enabled}, public ${open}, default scopes: ${always || "-"}, optional scopes: ${asked || "-"}`);
    const role = at.query(`with recursive held as (select k.id, k.name::text from keycloak_role k join realm r on r.default_role = k.id where r.name = 'door'
      union select k.id, coalesce((select client_id || ' ' from client where id = k.client), '') || k.name from held join composite_role x on x.composite = held.id join keycloak_role k on k.id = x.child_role) select name from held order by 1`).split("\n");
    t.diagnostic(`the default role holds: ${role.join(", ")}`);
    assert.deepEqual(role, ["account manage-account", "account manage-account-links", "account view-profile", "default-roles-door", "offline_access", "uma_authorization"]);
    assert.deepEqual(clients.filter(([, , , always]) => always.split(" ").includes("offline_access")), []);
    assert.deepEqual(clients.filter(([, , , , asked]) => asked.split(" ").includes("offline_access")).map(([id]) => id),
      ["account", "account-console", "admin-cli", "broker", "realm-management", "security-admin-console"]);
    assert.deepEqual(clients.find(([id]) => id === "app").slice(3), ["basic email profile", ""]);
  });

  test("a session of a day ends when the operator signs its person out, or everybody", async (t) => {
    const clients = at.query(`select c.client_id ${own} where c.public_client and c.enabled order by 1`).split("\n");
    const backs = { account: `${REALM}/account/`, "account-console": `${REALM}/account/`, "security-admin-console": `${BASE}/admin/door/console/`, app: APP };
    const kept = new Map([[one, []], [all, []]]);
    for (const [me, tokens] of kept) for (const id of clients) {
      const back = backs[id] ?? `${REALM}/account/`;
      // Asked with the cookies of the person's browser: the page behind the address would use the code up for itself.
      const asked = request({ scope: "openid offline_access" }, id, back);
      const cookie = (await me.context.cookies(asked.url)).map(({ name, value }) => `${name}=${value}`).join("; ");
      const answer = await ask(asked.url, { headers: { cookie } });
      const to = answer.headers.location ? new URL(answer.headers.location).searchParams : new URLSearchParams();
      const got = to.has("code") ? await post("token", { grant_type: "authorization_code", code: to.get("code"), client_id: id, redirect_uri: back, code_verifier: asked.verifier }) : {};
      const kind = got.refresh_token ? read(got.refresh_token).typ : null;
      if (me === one) t.diagnostic(`${id}, asked for offline_access: ${kind ? `a token of the kind ${kind}, good for ${got.refresh_expires_in} s; the access token for ${got.expires_in} s` : `none (${to.get("error") ?? got.error_description ?? `answer ${answer.status}`})`}`);
      if (kind) { tokens.push({ id, token: got.refresh_token, kind }); assert.ok(got.expires_in <= 300, "an access token lives five minutes"); }
      for (const [path, form] of [["token", { grant_type: "password", username: "one@example.org", password: "x" }], ["auth/device", {}]]) {
        const no = await post(path, { ...form, client_id: id, scope: "openid offline_access" });
        assert.deepEqual([no.access_token, no.refresh_token, no.device_code], [undefined, undefined, undefined], `${id}, ${path}`);
      }
    }
    for (const [me, tokens] of kept) {
      await start(me);
      const { code } = me;
      const got = await post("token", { grant_type: "authorization_code", code, client_id: "app", redirect_uri: APP, code_verifier: me.asked.verifier });
      tokens.push({ id: "app", token: got.refresh_token, kind: read(got.refresh_token).typ });
      assert.deepEqual(tokens.map(({ id, kind }) => `${id} ${kind}`), ["account Offline", "account-console Offline", "security-admin-console Offline", "app Refresh"]);
    }
    const works = async (me, when) => { const told = [];
      for (const one of kept.get(me)) {
        const got = await post("token", { grant_type: "refresh_token", refresh_token: one.token, client_id: one.id });
        if (got.refresh_token) one.token = got.refresh_token;
        told.push(got.access_token ? "works" : got.error_description);
      }
      t.diagnostic(`${when}: ${kept.get(me).map(({ id, kind }, at) => `${id} ${kind}: ${told[at]}`).join(", ")}`);
      return told.filter((word) => word === "works").length; };
    const flags = (email) => at.query(`select string_agg(distinct s.offline_flag, ' ' order by s.offline_flag) from offline_user_session s join user_entity u on u.id = s.user_id join realm r on r.id = u.realm_id and r.name = 'door' where u.email = '${email}'`);
    assert.deepEqual([await works(one, "one, before"), await works(all, "all, before"), flags("one@example.org"), flags("all@example.org")], [4, 4, "0 1", "0 1"]);
    const type = (text) => { const done = at.type(text); assert.equal(done.status, 0, `${text}\n${done.stdout}\n${done.stderr}`); return done.stdout; };
    const seen = type(commands("CHANGELOG.md", "Who is signed in, since when"));
    for (const flag of [0, 1]) assert.match(seen, new RegExp(`one@example\\.org( +\\| [\\d :-]+){2} \\| +${flag} +\\|`), "the usual session and the long one");
    const [signOut, signOutAll] = commands("CHANGELOG.md", "Then, before you open the door again, end the sessions").split("\n");
    await at.desk(async () => {
      type(signOut.replace("THE-ID", at.query("select u.id from user_entity u join realm r on r.id = u.realm_id and r.name = 'door' where u.email = 'one@example.org'")));
      assert.deepEqual([await works(one, "one, signed out by the operator"), await works(all, "all, meanwhile")], [0, 4]);
      type(signOutAll);
      assert.equal(await works(all, "all, everybody signed out"), 0);
    });
    assert.deepEqual([await works(one, "one, the door open again"), await works(all, "all, the door open again")], [0, 0]);
    assert.deepEqual([flags("one@example.org"), flags("all@example.org")], ["", ""]);
  });
});

describe("the repair, broken off after each command that writes", { ...options, timeout: 3_000_000 }, () => {
  // Every sign-in here is tried at the desk, while the steps stand as the broken-off repair left them: the same Keycloak, the same data.
  const F = "authentication/flows/name%20and%20recovery%20code/executions";
  let at, keyed, count = 0;
  before(async () => {
    if (!LIVE) return;
    at = door("door-test-1", { DOOR_NEW_PEOPLE: "true", DOOR_APP_REDIRECT: APP, DOOR_RECOVERY_CODES: "true" }, realmOf100());
    at.remove();
    await at.open();
    keyed = await person();
    await register(keyed, "keyed@example.org");
    await giveUp("bare@example.org");
  });
  after(async () => { await keyed?.context.close(); at?.remove(); });

  test("nothing gets weaker than 1.0.0 was, passkeys and codes go on working, and the next whole run repairs", async (t) => {
    const repair = commands("CHANGELOG.md", "### Repair a door first started with 1.0.0");
    const writes = repair.split("\n").filter((line) => /^(proof|condition|choice)=|^(kc|add|ask) /.test(line) || /kc delete "authentication\/executions\/\$old"/.test(line)).map((line) => line.replace(/^.*then (kc delete)/, "$1").slice(0, 76));
    assert.equal(writes.length, 9, writes.join("\n"));
    const steps = () => at.kcadm("get", F, "-r", "door", "--format", "csv", "--noquotes", "--fields", "level,requirement,priority,providerId,displayName,alias").replaceAll("\r", "").trim();
    const configs = () => at.query("select count(*) from authenticator_config where alias = 'no passkey yet'");
    /** Types the repair and kills its shell right after the command number `after` that writes, as a closed terminal does. */
    const broken = (after) => {
      const counter = join(work, `writes-${count++}`);
      writeFileSync(counter, "0");
      const done = at.type(`eval "$(declare -f kc | sed '1s/kc/real/')"
        kc() { real "$@"; local r=$?; case $1 in create|update|delete) n=$(($(cat '${counter}') + 1)); echo $n > '${counter}'; if [ $n -ge ${after} ]; then kill -9 $BLOCK; fi;; esac; return $r; }
        ${repair.replace("(\n", "(\nBLOCK=$BASHPID\n")}`);
      assert.equal(readFileSync(counter, "utf8").trim(), String(after), "killed after that command, and nothing written after it");
      assert.doesNotMatch(done.stdout, /repaired/i);
      assert.notEqual(done.status, 0);
    };
    await at.desk(async () => {
      const [asIn100] = [steps()];
      const top = at.query("select f.id from authentication_flow f join realm r on r.id = f.realm_id where r.name = 'door' and f.alias = 'name and recovery code'");
      const rounds = [...writes.map((what, at) => ({ what, breaks: [at + 1] })), { what: "a second run: kc delete of what the first one left", breaks: [3, 1] }];
      for (const { what, breaks } of rounds) {
        const email = `coded-${count}@example.org`, me = await person();
        me.sub = (await register(me, email)).sub;
        me.codes = await makeCodes(me);
        await keepCodes(me);
        await claims(me);
        const held = at.held(email);
        for (const after of breaks) broken(after);
        const seen = [];
        // By the address alone nobody is in. Who has no codes yet may be offered to make some, as on 1.0.0, and nobody else.
        for (const [who, mayMake] of [["keyed@example.org", true], ["bare@example.org", true], [email, false]]) {
          const thief = await person();
          await typeAddress(thief, who);
          const offered = await thief.page.locator("#saveRecoveryAuthnCodesBtn, #registerWebAuthn").count();
          assert.equal(thief.code, null, `${what}: ${who} by the address alone`);
          assert.equal(await isIn(thief), null, `${what}: ${who} by the address alone`);
          if (!mayMake) assert.equal(offered, 0, `${what}: ${who} has codes, and new ones are offered`);
          seen.push(`${who.replace(/[-@].*/, "")}: ${offered ? "offered to make some, as on 1.0.0" : "refused"}`);
          await thief.context.close();
        }
        const wrong = await person();
        await typeAddress(wrong, email);
        await askForCode(wrong);
        const asks = async (one, code) => {
          await one.page.locator("#recoveryCodeInput").fill(code);
          const answer = one.page.waitForResponse((page) => page.request().method() === "POST" && page.url().includes("/login-actions/"));
          await one.page.locator("#kc-login").click();
          await answer;
          await pause(1000);
        };
        await asks(wrong, "WRNG00000000");
        assert.equal(wrong.code, null, `${what}: a wrong code`);
        assert.equal(await isIn(wrong), null, `${what}: a wrong code`);
        await wrong.context.close();
        // With a code, and with the passkey. Where a second proof is asked for, as 1.0.0 did after a passkey, the next code is given.
        const more = async (one) => { let times = 0; while (!one.code && times < 3 && await one.page.locator("#recoveryCodeInput, #try-another-way").count()) { await askForCode(one); await asks(one, me.codes.shift()); times++; } return times; };
        const elsewhere = await person();
        await typeAddress(elsewhere, email);
        seen.push(`codes asked for on the way in with a code: ${await more(elsewhere)}`);
        assert.equal((await claims(elsewhere)).sub, me.sub, `${what}: with a code`);
        await elsewhere.context.close();
        await me.context.clearCookies();
        await start(me);
        await usePasskey(me);
        await pause(1000);
        seen.push(`after a passkey: ${await more(me)}`);
        assert.equal((await claims(me)).sub, me.sub, `${what}: with the passkey`);
        assert.equal(at.held(email), held, what);
        // The next whole run.
        const left = configs(), done = at.type(repair);
        assert.deepEqual([done.status, done.stdout.trim().split("\n").pop()], [0, breaks.at(-1) === 9 ? "This door is repaired already." : "Repaired."], `${what}\n${done.stdout}\n${done.stderr}`);
        assert.equal(configs(), "1", `${what}: the setting is there once`);
        const thief = await person();
        await typeAddress(thief, "keyed@example.org");
        assert.deepEqual([await thief.page.locator("#saveRecoveryAuthnCodesBtn, #registerWebAuthn").count(), thief.code], [0, null], `${what}: repaired`);
        await thief.context.close();
        t.diagnostic(`broken off after ${breaks.join(", then ")} (${what}): ${seen.join("; ")}; settings "no passkey yet" left: ${left}; then: ${done.stdout.trim().split("\n").pop()}`);
        await me.context.close();
        // Back to the steps of 1.0.0 for the next place.
        const block = steps().split("\n").length && at.kcadm("get", F, "-r", "door", "--format", "csv", "--noquotes", "--fields", "id,level,displayName").replaceAll("\r", "").split("\n").find((line) => line.includes(",0,proof after the name")).split(",")[0];
        at.kcadm("create", "authentication/executions", "-r", "door", "-s", `parentFlow=${top}`, "-s", "requirement=REQUIRED", "-s", "priority=20", "-s", "authenticator=auth-recovery-authn-code-form");
        at.kcadm("delete", `authentication/executions/${block}`, "-r", "door");
        assert.deepEqual([steps(), configs()], [asIn100, "0"], "the steps of 1.0.0 again");
      }
      const last = at.type(repair);
      assert.equal(last.stdout.trim(), "Repaired.", last.stderr);
    });
  });
});
