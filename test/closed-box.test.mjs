// SPDX-License-Identifier: Apache-2.0
// Keeps docs/in-a-closed-box.md true: runs the guide's own command, once with our theme and once with a stranger's. It needs the box and
// Keycloak, and fetches nothing:
//   OGYGIA=... KEYCLOAK=... JAVA_HOME=... node --test test/closed-box.test.mjs
// On a computer where systemd hands out the control group, put the guide's `systemd-run ...` words before it.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { appendFileSync, cpSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const missing = ["OGYGIA", "KEYCLOAK", "JAVA_HOME"].filter((name) => !process.env[name]);
const skip = missing.length ? `not declared: ${missing.join(", ")}` : false;
const commands = [...readFileSync(join(ROOT, "docs/in-a-closed-box.md"), "utf8").matchAll(/node (closed-box\/knock\.mjs)((?: \S+)+)$/gm)];

/** The guide's command with its folders put into one that is removed afterwards. */
function typed([, program, words], theme) {
  const room = mkdtempSync(join(tmpdir(), "door-box-"));
  try {
    const [, ...second] = words.trim().split(" ");
    if (second.length) { cpSync(join(ROOT, "theme"), join(room, "theme"), { recursive: true }); theme(join(room, "theme")); }
    const ran = spawnSync(process.execPath, [program, join(room, "try"), ...second.map(() => join(room, "theme"))], { cwd: ROOT, encoding: "utf8" });
    const out = join(room, "try/out");
    return { code: ran.status, said: ran.stdout + ran.stderr, left: readdirSync(out).sort(), page: readFileSync(join(out, "sign-in.html"), "utf8") };
  } finally { rmSync(room, { recursive: true, force: true }); }
}

test("the guide shows two commands: our theme, and a stranger's", () => {
  assert.deepEqual(commands.map(([, , words]) => words.trim().split(" ").length), [1, 2]);
});

test("the door answers inside the box, and outside nothing listens", { skip }, () => {
  const { code, said, left, page } = typed(commands[0]);
  assert.equal(code, 0, said);
  assert.match(said, /from inside: {2}"https:\/\/localhost:\d+ answers 200, a page called: Sign in to A door nobody can knock on"/);
  assert.match(said, /from outside: https:\/\/localhost:\d+ ECONNREFUSED/);
  assert.deepEqual(left, ["answer.txt", "keycloak.log", "sign-in.html"]);
  assert.match(page, /door\.css/);
});

test("a stranger's theme is the one that is shown", { skip }, () => {
  const { code, said } = typed(commands[1], (theme) => appendFileSync(join(theme, "login/messages/messages_en.properties"), "\nloginTitle=A stranger painted this\n"));
  assert.equal(code, 0, said);
  assert.match(said, /a page called: A stranger painted this"/);
});
