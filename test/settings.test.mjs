// SPDX-License-Identifier: Apache-2.0
// What the files say, without a container: node --test test/settings.test.mjs. No package is needed.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const read = (path) => readFileSync(join(ROOT, path), "utf8");
const files = (folder) => readdirSync(join(ROOT, folder), { recursive: true, withFileTypes: true })
  .filter((one) => one.isFile()).map((one) => relative(ROOT, join(one.parentPath, one.name)));
const realm = JSON.parse(read("realm/door-realm.json"));
const compose = read("compose.yml");
const settings = compose.split("\n").filter((line) => !/^\s*#/.test(line)).join("\n");
const flow = (alias) => realm.authenticationFlows.find((one) => one.alias === alias);
/** Every step of a flow, the flows inside it included. */
const steps = (alias) => flow(alias).authenticationExecutions
  .flatMap((one) => (one.authenticatorFlow ? steps(one.flowAlias) : [one]));
const messages = (language) => Object.fromEntries(read(`theme/login/messages/messages_${language}.properties`)
  .split("\n").filter((line) => line && !line.startsWith("#")).map((line) => [line.slice(0, line.indexOf("=")), line.slice(line.indexOf("=") + 1)]));

test("no step of any flow takes a password", () => {
  const taking = /password-form|validate-password|reset-password|registration-password|username-password|otp|http-basic|spnego/;
  const all = realm.authenticationFlows.flatMap((one) => one.authenticationExecutions).filter((one) => !one.authenticatorFlow);
  assert.ok(all.length > 10, "the flows were read");
  assert.deepEqual(all.map((one) => one.authenticator).filter((one) => taking.test(one)), []);
  assert.deepEqual(realm.requiredActions.map((one) => one.alias).filter((one) => /PASSWORD|TOTP|^webauthn-register$/.test(one)), []);
  assert.equal(realm.resetPasswordAllowed, false);
});

test("a token is never given for a name and a password, and nothing can be reset", () => {
  for (const which of ["directGrantFlow", "resetCredentialsFlow"]) {
    assert.deepEqual(flow(realm[which]).authenticationExecutions.map((one) => [one.authenticator, one.requirement]), [["deny-access-authenticator", "REQUIRED"]]);
  }
  for (const one of realm.clients) assert.equal(one.directAccessGrantsEnabled, false, one.clientId);
});

test("every flow the realm names exists, for each value the operator may declare", () => {
  const named = [...Object.keys(realm).filter((key) => key.endsWith("Flow")).map((key) => realm[key]),
    ...realm.identityProviders.map((one) => one.firstBrokerLoginFlowAlias)];
  for (const name of named) {
    for (const value of ["true", "false"]) assert.ok(flow(name.replace(/\$\{[A-Z_]+\}/, value)), `${name} with ${value}`);
  }
});

/** Keycloak counts a REQUIRED step that a person has not set up yet as passed, and offers to set it up: after a name alone that lets
    anybody in. It does so for the steps a person may set up while signing in; the passkey without a name is none of them. */
test("nothing that a person could set up on the way stands REQUIRED in a sign-in, and a block with a condition holds one", () => {
  const all = realm.authenticationFlows.flatMap((one) => one.authenticationExecutions);
  const proofs = all.filter((one) => !one.authenticatorFlow && /recovery|otp|^webauthn-authenticator$/.test(one.authenticator));
  assert.ok(proofs.length > 0, "the step that asks for a code was read");
  assert.deepEqual(proofs.filter((one) => one.requirement !== "ALTERNATIVE"), []);
  // Without a condition in it that is switched on, such a block is left out, and the name alone would do.
  const blocks = all.filter((one) => one.requirement === "CONDITIONAL");
  assert.deepEqual(blocks.map((one) => one.flowAlias), ["proof after the name"]);
  const [condition, proof, ...more] = flow("proof after the name").authenticationExecutions;
  assert.deepEqual([condition.authenticator, condition.requirement, proof.flowAlias, proof.requirement, more.length], ["conditional-credential", "REQUIRED", "code or passkey", "REQUIRED", 0]);
  assert.deepEqual(realm.authenticatorConfig.find((one) => one.alias === condition.authenticatorConfig).config, { credentials: "webauthn-passwordless", included: "false" });
  // A step beside others that is ALTERNATIVE is not asked for where one of them is REQUIRED.
  for (const one of realm.authenticationFlows) {
    const kinds = new Set(one.authenticationExecutions.map((step) => step.requirement));
    assert.ok(!(kinds.has("ALTERNATIVE") && (kinds.has("REQUIRED") || kinds.has("CONDITIONAL"))), one.alias);
  }
});

test("an outside sign-in is joined to a known account only after that account's passkey", () => {
  for (const value of ["true", "false"]) {
    const list = steps(`outside sign-in, new people ${value}`);
    const last = list.slice(-3).map((one) => [one.authenticator, one.requirement]);
    assert.deepEqual(last, [["idp-confirm-link", "REQUIRED"], ["idp-auto-link", "REQUIRED"], ["webauthn-authenticator-passwordless", "REQUIRED"]]);
  }
  assert.equal(steps("outside sign-in, new people false").some((one) => one.authenticator === "idp-create-user-if-unique"), false);
});

test("the passkey is found by the device, checked by a finger, a face or a PIN, and made for the declared name", () => {
  const policy = (name) => realm[`webAuthnPolicyPasswordless${name}`];
  assert.equal(policy("UserVerificationRequirement"), "required");
  assert.equal(policy("ResidentKey"), "required");
  assert.equal(policy("RpId"), "${DOOR_HOST}");
  assert.deepEqual(policy("ExtraOrigins"), []);
  const make = realm.requiredActions.find((one) => one.alias === "webauthn-register-passwordless");
  assert.deepEqual([make.enabled, make.defaultAction], [true, true]);
});

test("Google is off until declared, is asked for two things, and keeps its secret out of the files", () => {
  const [google, ...others] = realm.identityProviders;
  assert.deepEqual(others, []);
  assert.equal(google.providerId, "google");
  assert.equal(google.enabled, "${DOOR_GOOGLE}");
  assert.equal(google.config.defaultScope, "openid email");
  assert.equal(google.config.clientSecret, "${vault.google}");
  assert.deepEqual([google.storeToken, google.trustEmail], [false, false]);
  // Should a name come all the same, nothing is kept of it.
  assert.deepEqual(realm.identityProviderMappers.map((one) => [one.identityProviderAlias, one.identityProviderMapper, one.config.attribute, one.config["attribute.value"]]),
    ["firstName", "lastName"].map((name) => ["google", "hardcoded-attribute-idp-mapper", name, ""]));
  assert.match(settings, /DOOR_GOOGLE: "\$\{DOOR_GOOGLE_CLIENT_ID:\+true\}"/);
  assert.match(settings, /\{source: google, target: door_google\}/);
});

test("the example client: PKCE with S256, one exact address, no implicit flow", () => {
  const [app, ...others] = realm.clients;
  assert.deepEqual(others, []);
  assert.equal(app.attributes["pkce.code.challenge.method"], "S256");
  assert.deepEqual(app.redirectUris, ["${DOOR_APP_REDIRECT}"]);
  assert.deepEqual([app.implicitFlowEnabled, app.serviceAccountsEnabled, app.fullScopeAllowed], [false, false, false]);
});

test("sessions and tokens end early, wrong tries slow down, events keep no list of who came when", () => {
  assert.ok(realm.accessTokenLifespan <= 300 && realm.ssoSessionIdleTimeout <= 1800 && realm.ssoSessionMaxLifespan <= 28800);
  assert.deepEqual([realm.bruteForceProtected, realm.permanentLockout, realm.sslRequired], [true, false, "all"]);
  assert.equal(realm.enabledEventTypes.includes("LOGIN"), false);
  assert.ok(realm.eventsExpiration <= 604800);
});

test("each value the realm file reads is given by the compose file, and each is in .env.example", () => {
  const wanted = new Set([...read("realm/door-realm.json").matchAll(/\$\{([A-Z_]+)\}/g)].map((one) => one[1]));
  assert.ok(wanted.size >= 8);
  for (const name of wanted) assert.match(settings, new RegExp(`^    ${name}: "`, "m"), name);
  const declared = new Set([...settings.matchAll(/\$\{(DOOR_[A-Z_]+)/g)].map((one) => one[1]));
  const example = new Set([...read(".env.example").matchAll(/^#?(DOOR_[A-Z_]+)=/gm)].map((one) => one[1]));
  assert.deepEqual([...example].sort(), [...declared].sort());
});

test("a value that must be declared has no default and is asked for by name", () => {
  for (const name of ["DOOR_HOST", "DOOR_CERTIFICATE", "DOOR_CERTIFICATE_KEY", "DOOR_DATA_FILES"]) {
    assert.match(settings, new RegExp(`\\$\\{${name}:\\?${name} is not declared`), name);
    assert.doesNotMatch(settings, new RegExp(`\\$\\{${name}:?-`), name);
    assert.match(read(".env.example"), new RegExp(`^${name}=$`, "m"), name);
  }
  assert.match(settings, /\$\{DOOR_GOOGLE_CLIENT_ID:\+\$\{DOOR_GOOGLE_SECRET:\?DOOR_GOOGLE_SECRET is not declared/);
});

test("the containers: two pinned images, not root, read-only, no capability, limits, and no port but the TLS one", () => {
  assert.deepEqual([...settings.matchAll(/(?:FROM|image:) (.*)/g)].map((one) => one[1]),
    ["quay.io/keycloak/keycloak:26.8@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165",
      "postgres:18.6@sha256:e3d24f6906d0760bf4da0dae872415391ededefad23fd471c47dc53b0ddf3c42"]);
  for (const line of ['user: "65534:1000"', "read_only: true", "cap_drop: [ALL]", 'security_opt: ["no-new-privileges:true"]'])
    assert.equal(settings.split(line).length - 1, 2, `${line}, once for Keycloak and once for the database`);
  assert.match(settings, /mem_limit: \d+m\n  memswap_limit: \d+m\n  pids_limit: \d+\n  healthcheck:/);
  assert.match(settings, /    mem_limit: \d+m\n    memswap_limit: \d+m\n    pids_limit: \d+\n    healthcheck:/);
  assert.deepEqual([...settings.matchAll(/ports: \["(.*)"\]/g)].map((one) => one[1]),
    ["${DOOR_ADDRESS:-127.0.0.1}:${DOOR_PORT:-443}:8443", "127.0.0.1:${DOOR_PORT:-443}:8443"]);
  assert.doesNotMatch(settings, /HTTP_ENABLED|privileged|docker\.sock|network_mode|:8080|start-dev/i);
});

test("the database: TLS on both ends, its password from a file, no port, and a network that leads nowhere", () => {
  assert.match(settings, /ENV KC_DB=postgres /);
  assert.match(settings, /KC_DB_URL: "jdbc:postgresql:\/\/data:5432\/door\?sslmode=verify-full&sslrootcert=/);
  const data = settings.slice(settings.indexOf("\n  data:\n    build:"), settings.indexOf("\nnetworks:"));
  assert.doesNotMatch(data, /ports:|default/);
  assert.match(data, /networks: \[data\]/);
  assert.match(settings, /\nnetworks:\n  data:\n    internal: true\n/);
  assert.doesNotMatch(settings, /PASSWORD: |dev-file|dev-mem/);
  const rules = read("data/pg_hba.conf").split("\n").filter((line) => line && !line.startsWith("#")).map((line) => line.split(/\s+/));
  assert.deepEqual(rules, [["local", "all", "postgres", "peer"], ["hostssl", "door", "door", "all", "scram-sha-256"]]);
});

test("the door has no administration; the desk has it, asks to be named, and is on this computer only", () => {
  const off = [...settings.matchAll(/WITHOUT: (.*)/g)].map((one) => one[1].split(","));
  assert.equal(off.length, 2);
  assert.ok(off[0].includes("admin") && off[0].includes("admin-api"));
  assert.match(settings, /  desk:\n    <<: \*door\n    profiles: \[desk\]/);
  assert.doesNotMatch(settings, /BOOTSTRAP_ADMIN/);
});

test("nothing of the pages comes from another address", () => {
  const all = [...files("theme"), "realm/door-realm.json"];
  assert.ok(all.length >= 6);
  for (const path of all) assert.doesNotMatch(read(path), /https?:\/\/|@import|["'(]\/\/[a-z]/i, path);
  assert.equal(all.some((path) => /\.(m?js|woff2?|ttf)$/.test(path)), false, "no script and no font of ours");
  assert.match(realm.browserSecurityHeaders.contentSecurityPolicy, /^default-src 'self';/);
});

test("the theme rests on Keycloak's: one template, the rest colours and words", () => {
  assert.match(read("theme/login/theme.properties"), /^parent=keycloak\.v2$/m);
  assert.deepEqual(files("theme").filter((path) => path.endsWith(".ftl")), ["theme/login/footer.ftl"]);
});

test("the gate is drawn by the stylesheet alone, moves nothing, and its colours stand at the top", () => {
  const css = read("theme/login/resources/css/door.css").replace(/\/\*[\s\S]*?\*\//g, "");
  assert.doesNotMatch(css.replace(/@media \(prefers-reduced-motion: reduce\) \{[\s\S]*?\n\}/, ""), /animation|transition|@keyframes/);
  assert.match(css, /@media \(prefers-reduced-motion: reduce\)/);
  assert.doesNotMatch(css.replace(/url\("\.\.\/img\/[^"]*"\)/g, ""), /url\(/);
  const [day, night] = [/^:root \{([\s\S]*?)\n\}/m, /^:root\.pf-v5-theme-dark \{([\s\S]*?)\n\}/m].map((one) => css.match(one)[1]);
  for (const name of ["iron", "bar", "edge", "light"]) for (const part of [day, night]) assert.match(part, new RegExp(`--gate-${name}: #[0-9a-f]{6};`), name);
  // A colour is said once, there, and by its name everywhere else.
  assert.deepEqual(css.replace(day, "").replace(night, "").match(/#[0-9a-f]{3,8}\b(?=[;, )])/gi) ?? [], []);
});

/** What is wrong with the star of a stylesheet and the words around it. */
function starFaults(css, others) {
  const plain = css.replace(/\/\*[\s\S]*?\*\//g, ""), rule = plain.match(/^#kc-header::before \{([\s\S]*?)\n\}/m)?.[1] ?? "";
  const wrong = {
    "it is not there": !/clip-path: polygon\(evenodd,/.test(rule) || !/width: var\(--door-star-size\)/.test(rule) || !/^ {2}--door-star-size: [1-9]\d*px;$/m.test(plain),
    "it has words": !/^\s*content: "";$/m.test(rule),
    "it loads something": /url\(|image\(|image-set\(/.test(rule),
    "it moves": /animation|transition/.test(rule),
    "it is gone where people choose their own colours": !/@media \(forced-colors: active\) \{[\s\S]*#kc-header::before \{ background: CanvasText; forced-color-adjust: none; \}/.test(plain),
    "a page or a word file speaks of it": others.some((text) => /\bstars?\b|\bsterne?\b|[\u2605\u2606\u2b50]/i.test(text)),
  };
  return Object.keys(wrong).filter((one) => wrong[one]);
}

test("the star: drawn by the stylesheet, without a word for anybody or for a screen reader, and nothing is loaded for it", () => {
  // Drawn as an empty ::before it is no element, so a screen reader has nothing to say; words could come only through `content` or a page.
  const css = read("theme/login/resources/css/door.css"), others = files("theme").filter((path) => /\.(ftl|properties)$/.test(path)).map(read);
  assert.ok(others.length >= 4);
  assert.deepEqual(starFaults(css, others), []);
  // Each fault is seen when it is there.
  const broken = (from, to) => { assert.ok(css.includes(from), from); return css.replace(from, to); };
  const rule = css.match(/^#kc-header::before \{[\s\S]*?\n\}/m)[0], within = (from, to) => css.replace(rule, rule.replace(from, to));
  assert.deepEqual(starFaults(css.replace(rule, ""), others), ["it is not there", "it has words"]);
  assert.deepEqual(starFaults(broken("--door-star-size: 24px;", "--door-star-size: 0px;"), others), ["it is not there"]);
  assert.deepEqual(starFaults(within('content: "";', 'content: "" / "a star";'), others), ["it has words"]);
  assert.deepEqual(starFaults(within("background: var(--door-star);", 'background: url("../img/star.svg");'), others), ["it loads something"]);
  assert.deepEqual(starFaults(within("display: block;", "display: block; animation: glow 3s infinite;"), others), ["it moves"]);
  assert.deepEqual(starFaults(broken("  #kc-header::before { background: CanvasText; forced-color-adjust: none; }\n", ""), others), ["it is gone where people choose their own colours"]);
  assert.deepEqual(starFaults(css, [...others, "<span>The first star</span>"]), ["a page or a word file speaks of it"]);
});

test("the suggested name of a passkey differs each time: Keycloak refuses a name a person has used already", () => {
  assert.match(read("theme/login/footer.ftl"), /key == "webauthn-registration-init-label"><#return said\(key\) \+ \.now\?string/);
});

test("English and German hold the same words, with the same places to fill", () => {
  const [en, de] = [messages("en"), messages("de")];
  assert.deepEqual(Object.keys(de).sort(), Object.keys(en).sort());
  for (const key of Object.keys(en)) {
    assert.notEqual(de[key], en[key], key);
    assert.deepEqual((de[key].match(/\{\d\}/g) ?? []).sort(), (en[key].match(/\{\d\}/g) ?? []).sort(), key);
    // In a text with a place to fill, one apostrophe alone would hide the rest of it.
    if (/\{\d\}/.test(en[key])) for (const text of [en[key], de[key]]) assert.doesNotMatch(text.replaceAll("''", ""), /'/, key);
  }
  for (const [, key] of read("theme/login/footer.ftl").matchAll(/msg\("(door\w+)"\)/g)) assert.ok(en[key], key);
});

test("the German pages follow the English ones: the same sections, tables and commands", () => {
  const shape = (path) => {
    const parts = read(path).split(/^```\w*\n([\s\S]*?)^```$/m);
    const commands = parts.filter((_, at) => at % 2).map((one) => one.replace(/ +#.*$/gm, "").replaceAll("/pfad/zu/", "/path/to/"));
    const lines = parts.filter((_, at) => !(at % 2)).join("").split("\n");
    return { headings: lines.filter((line) => /^#+ /.test(line)).map((line) => line.split(" ")[0]), commands,
      rows: lines.filter((line) => /^\| `/.test(line)).map((line) => line.split("|")[1]) };
  };
  for (const [page, german] of [["README.md"], ["INSTALL.md"], ["docs/in-a-closed-box.md", "docs/de/in-a-closed-box.md"]]) {
    assert.ok(shape(page).commands.length > 1, page);
    assert.deepEqual(shape(german ?? `docs/de/${page}`), shape(page), page);
  }
});

test("every file and every section a page points to is there", () => {
  const anchor = (line) => line.replace(/^#+ /, "").toLowerCase().replace(/[^\p{L}\p{N} -]/gu, "").replaceAll(" ", "-");
  for (const page of ["README.md", "INSTALL.md", "CHANGELOG.md", "docs/in-a-closed-box.md", "docs/de/README.md", "docs/de/INSTALL.md", "docs/de/in-a-closed-box.md"]) {
    for (const [, target] of read(page).matchAll(/\]\((?!https:)([^)]+)\)/g)) {
      const [path, section] = target.split("#");
      const there = path ? join(dirname(page), path) : page;
      assert.ok(readFileSync(join(ROOT, there)), `${page}: ${target}`);
      if (section) assert.ok(read(there).split("\n").filter((line) => line.startsWith("#")).map(anchor).includes(section), `${page}: ${target}`);
    }
  }
});

test("the guide to the closed box: linked from both front pages, and its program leaves the box as closed as it is", () => {
  for (const [page, guide] of [["README.md", "docs/in-a-closed-box.md"], ["docs/de/README.md", "in-a-closed-box.md"]]) {
    assert.match(read(page), /\]\(https:\/\/github\.com\/dapp-it\/ironflow-ogygia\)/, page);
    assert.ok(read(page).includes(`](${guide})`), page);
  }
  const program = read("closed-box/knock.mjs");
  for (const guide of ["docs/in-a-closed-box.md", "docs/de/in-a-closed-box.md"]) {
    assert.match(read(guide), /node closed-box\/knock\.mjs \S/, guide);
    // the version the guide names is the one compose.yml says it starts
    assert.ok(read(guide).includes(compose.match(/Keycloak (\d+\.\d+\.\d+)/)[1]), guide);
  }
  assert.match(program, /room: "closed"/);
  assert.doesNotMatch(program, /room: "open"|KC_BOOTSTRAP_ADMIN|KC_HTTP_ENABLED|rejectUnauthorized|http:\/\//);
});
