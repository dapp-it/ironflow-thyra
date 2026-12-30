// node closed-box/knock.mjs FOLDER [THEME] - starts Keycloak, with this repository's realm and theme, inside the closed box of
// ironflow-ogygia, asks it for its sign-in page there, and knocks at the same address from outside. FOLDER is made, and
// FOLDER/out gets what the step left. THEME: a folder with another theme (login/ in it) in place of ours. docs/in-a-closed-box.md is the guide.
// OGYGIA, KEYCLOAK and JAVA_HOME name the folders of the box, of Keycloak and of Java.
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { cpSync, lstatSync, mkdirSync, openSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { get } from "node:https";
import { connect, createServer } from "node:net";
import { join } from "node:path";
import { setTimeout as pause } from "node:timers/promises";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = realpathSync(join(fileURLToPath(import.meta.url), "../.."));
const [first, ...rest] = process.argv.slice(2);
if (first === "--inside") await inside(...rest); else await outside(first, rest[0] ?? join(here, "theme"));

/** On your computer: declares the step, and knocks from here while the door inside stands open. */
async function outside(folder, theme) {
  const { OGYGIA, KEYCLOAK, JAVA_HOME } = process.env;
  if (!folder || !OGYGIA || !KEYCLOAK || !JAVA_HOME) {
    console.error("usage: OGYGIA=... KEYCLOAK=... JAVA_HOME=... node closed-box/knock.mjs FOLDER [THEME]");
    process.exit(1);
  }
  const box = (name) => import(pathToFileURL(join(realpathSync(OGYGIA), "box", name)));
  const [{ runEntry }, { readResult }] = [await box("box.mjs"), await box("result.mjs")];
  mkdirSync(folder);   // a new folder, so that nothing in it is from an earlier step
  mkdirSync(join(folder, "out"));
  const [node, keycloak, java, look, port] = [process.execPath, KEYCLOAK, JAVA_HOME, theme].map((one) => realpathSync(one)).concat(await freePort());
  const run = runEntry(null, [], [], { home: realpathSync(folder), measure: true, runtime: ["/usr", "/bin", "/sbin", "/lib", "/lib64"] });
  const step = run({
    run: [node, join(here, "closed-box/knock.mjs"), "--inside", keycloak, java, look, String(port)],
    reads: [node, keycloak, java, look, join(here, "closed-box"), join(here, "realm")],
    outputs: ["out/"],
    env: { PATH: "/usr/bin:/bin" },
    limits: { memoryMb: 1024, cpus: 2, processes: 400, diskMb: 1024, printKb: 64 },
    wall: { room: "closed", lighterBecause: "gVisor, the stronger wall, is not declared here" },
  }, { timeoutMs: 240_000 });

  let ended = false, open = false;
  step.finally(() => { ended = true; });
  while (!ended && !open) { await pause(100); open = lstatSync(join(folder, "out", `open-${port}`), { throwIfNoEntry: false })?.isFile() ?? false; }
  const outsideSays = open && !ended ? await knock(port) : "not tried: the door inside did not open";
  const result = await step;
  const read = (name) => { const { data, refused } = readResult(join(folder, "out"), name); return refused ?? data.toString(); };
  // what the step wrote is its own word, and printed as a quoted text: nothing in it can steer the terminal
  console.log(`from inside:  ${JSON.stringify(read("answer.txt").trim())}`);
  console.log(`from outside: https://localhost:${port} ${outsideSays}`);
  console.log(`the step:     ${result.refused ?? `code ${result.code}, ${JSON.stringify({ over: result.over, timedOut: result.timedOut, ...result.cost })}`}`);
  process.exitCode = result.code === 0 && outsideSays === "ECONNREFUSED" ? 0 : 1;
}

/** In the box: a copy of Keycloak in the step's own temp folder, which goes when the step ends, and a key that goes with it. */
async function inside(keycloak, java, theme, port) {
  const room = process.env.TMPDIR, home = join(room, "keycloak"), store = join(room, "key.p12"), password = randomBytes(24).toString("hex");
  cpSync(keycloak, home, { recursive: true });
  cpSync(theme, join(home, "themes/door"), { recursive: true });
  cpSync(join(here, "realm"), join(home, "data/import"), { recursive: true });
  const log = openSync("out/keycloak.log", "w");
  const keytool = (...words) => finished(spawn(join(java, "bin/keytool"), [...words, "-keystore", store, "-storepass:env", "PASSWORD", "-alias", "door"],
    { env: { ...process.env, PASSWORD: password }, stdio: ["ignore", log, log] }));
  await keytool("-genkeypair", "-keyalg", "EC", "-groupname", "secp256r1", "-dname", "CN=localhost", "-ext", "san=dns:localhost", "-validity", "1");
  await keytool("-exportcert", "-rfc", "-file", join(room, "certificate.pem"));

  const door = spawn(join(home, "bin/kc.sh"), ["start", "--import-realm"], { stdio: ["ignore", log, log], env: { ...process.env,
    HOME: room, JAVA_HOME: java, JAVA_OPTS_APPEND: `-Djava.io.tmpdir=${room}`, KC_DB: "dev-file", KC_CACHE: "local", KC_FEATURES_DISABLED: "admin,admin-api,impersonation,ciba,device-flow,kerberos,organization",
    KC_HOSTNAME: `https://localhost:${port}`, KC_HTTPS_PORT: port, KC_HTTPS_KEY_STORE_FILE: store, KC_HTTPS_KEY_STORE_PASSWORD: password,
    DOOR_HOST: "localhost", DOOR_NAME: "A door nobody can knock on", DOOR_NEW_PEOPLE: "false", DOOR_RECOVERY_CODES: "false",
    DOOR_GOOGLE: "", DOOR_GOOGLE_CLIENT_ID: "", DOOR_APP: "", DOOR_APP_REDIRECT: "" } });
  let gone = false;
  door.on("exit", () => { gone = true; });
  while (!gone && await knock(port) !== "answers") await pause(500);
  if (gone) throw new Error("Keycloak ended before it opened: out/keycloak.log says why");

  const ca = readFileSync(join(room, "certificate.pem")), back = encodeURIComponent(`https://localhost:${port}/realms/door/account/`);
  const page = await fetched(`https://localhost:${port}/realms/door/protocol/openid-connect/auth?client_id=account-console&response_type=code&scope=openid`
    + `&redirect_uri=${back}&code_challenge=${randomBytes(32).toString("base64url")}&code_challenge_method=S256`, ca);
  writeFileSync("out/sign-in.html", page.text);
  const title = page.text.match(/<title>\s*([^<]*?)\s*<\/title>/)?.[1];
  writeFileSync("out/answer.txt", `https://localhost:${port} answers ${page.status}, a page called: ${title}\n`);
  writeFileSync(`out/open-${port}`, "");
  await pause(3000);   // time for a knock from outside
  rmSync(`out/open-${port}`);
  door.kill();
  await new Promise((done) => (gone ? done() : door.on("exit", done)));
  process.exit(page.status === 200 && title ? 0 : 1);
}

function finished(program) {
  return new Promise((done, fail) => program.on("error", fail).on("exit", (code) => (code === 0 ? done() : fail(new Error(`${program.spawnfile} ended with ${code}`)))));
}

/** Whether something listens at the address: "answers", or the system's word for why not. */
function knock(port) {
  return new Promise((done) => {
    const line = connect(Number(port), "127.0.0.1", () => { line.destroy(); done("answers"); }).on("error", (error) => done(error.code));
  });
}

function fetched(url, ca) {
  return new Promise((done, fail) => get(url, { ca, lookup: (_, how, found) => (how.all ? found(null, [{ address: "127.0.0.1", family: 4 }]) : found(null, "127.0.0.1", 4)) }, (answer) => {
    let text = "";
    answer.setEncoding("utf8").on("data", (more) => { text += more; }).on("end", () => done({ status: answer.statusCode, text }));
  }).on("error", fail));
}

/** A port nothing uses on this computer now, so that an answer from outside could only come from the door. */
function freePort() {
  return new Promise((done) => { const one = createServer().listen(0, "127.0.0.1", () => { const { port } = one.address(); one.close(() => done(port)); }); });
}
