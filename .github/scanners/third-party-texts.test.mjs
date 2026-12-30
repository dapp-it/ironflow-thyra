// node --test third-party-texts.test.mjs - no text somebody else published lies in this repository as a copy.
//
// The rule: a third party's publication is recorded (whose, title, date, source, sha256, where it lies) and never copied. What git holds
// is published with a push, and a copy of somebody's text is one nobody gave us the right to publish.
//
// Two guards, both over the tracked tree plus what is staged (git ls-files --cached), so a copy is caught before its commit; an untracked
// file is not looked at. A text that is listed and cannot be read is a fault of its own:
//  1. every text under docs/business/Inputs, the folder of what our own teams send (README aside), names our own side within its first
//     eight lines: "team input", "cross-team", "user-provided", "the founder", "the owner", "AI text", or an addendum, deltas or review
//     line with its day. A page dump ("=== PAGE 1 ===") is never our own text.
//  2. any tracked text file over 20 KB that begins as a page dump, or whose first twelve lines name an outside author (Herausgeber, Autor,
//     Author, Published by, Publisher, Copyright, ©, Impressum) without naming our own side, is refused. A content word such as "white
//     paper" is no author.
// Red: the line names the file. Record whose text it is and take the text out of git.
//
// THIRD_PARTY_TEXTS_REPO names the checkout to judge; nothing is excused there. This repository's workflow and its hook always name it.
// Without it the check judges Iron-Flow, where it came from, and reads its scripts/security/third-party-texts.house.json: Iron-Flow's
// further names for its own side, and its files from before the rule, each with the reason. That file is Iron-Flow's alone.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../..");
const OVERRIDDEN = Boolean(process.env.THIRD_PARTY_TEXTS_REPO);
const REPO = OVERRIDDEN ? path.resolve(process.env.THIRD_PARTY_TEXTS_REPO) : HERE;
const INPUTS = "docs/business/Inputs";
const LIMIT = 20 * 1024;
const TEXT = /\.(md|txt|markdown|rst|adoc)$/i;
const HOUSE = OVERRIDDEN ? { names: [], recorded: {} } : JSON.parse(readFileSync(path.join(HERE, "scripts/security/third-party-texts.house.json"), "utf8"));
const OURS = new RegExp(`(${["team input", "cross-team", "user-provided", "the founder", "the owner", "AI text", ...HOUSE.names].join("|")}|(addendum|deltas|review).{0,80}\\b20\\d\\d-\\d\\d-\\d\\d)`, "i");
const PAGE_DUMP = /^\s*===\s*PAGE\s+1\s*===/m;
const OUTSIDE_AUTHOR = /(Herausgeber|Herausgegeben von|\bAutor(in|en)?\b|\bAuthors?\s*[:—-]|Published by|Publisher\s*:|Copyright|©|Impressum)/i;

// The files that were in the tree before the rule, each with whose text it is and why it is still here. A new copy is refused.
export const RECORDED_BEFORE_THE_RULE = new Map(Object.entries(HOUSE.recorded));

const git = (root, ...args) => execFileSync("git", ["-C", root, ...args], { maxBuffer: 1024 * 1024 * 1024, stdio: ["ignore", "pipe", "ignore"] });

// Every file git holds or has staged, by its name as it is: with -z git writes no name in quotes. Left out is a submodule, which holds no
// file here, and a link that leads nowhere, which holds no text.
export function listFiles(root) {
  const records = git(root, "ls-files", "--cached", "--stage", "-z").toString("utf8").split("\0").filter(Boolean);
  const files = records.map((record) => ({ mode: record.slice(0, 6), name: record.slice(record.indexOf("\t") + 1) }));
  return [...new Set(files.filter(({ mode, name }) => mode !== "160000" && (mode !== "120000" || existsSync(path.join(root, name)))).map(({ name }) => name))];
}

// The bytes of a listed file: as they lie in the folder, and as git holds them when they are not there. Null when neither can be read.
function bytesOf(root, f) {
  try {
    return readFileSync(path.join(root, f));
  } catch {
    try {
      return git(root, "cat-file", "blob", `:0:${f}`);
    } catch {
      return null;
    }
  }
}

// The text in those bytes: UTF-8, UTF-16 by its mark, and Windows' Latin letters for what is neither. Null when it is no text.
function textOf(bytes) {
  if (bytes === null) return null;
  const mark = bytes.subarray(0, 2).toString("hex");
  if (mark === "fffe" || mark === "feff") return new TextDecoder(mark === "fffe" ? "utf-16le" : "utf-16be").decode(bytes);
  if (bytes.includes(0)) return null;
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return new TextDecoder("windows-1252").decode(bytes);
  }
}

// A name on one line of a report, whatever is in it.
const shown = (f) => JSON.stringify(f).slice(1, -1);

export function faults(root, files = listFiles(root), recorded = RECORDED_BEFORE_THE_RULE) {
  const out = [];
  for (const f of files) {
    if (!TEXT.test(f)) continue;
    const known = recorded.get(f);
    const bytes = bytesOf(root, f);
    const text = textOf(bytes);
    if (text === null) {
      out.push(`${shown(f)}: cannot be read as text, so nothing says whose it is: keep it as UTF-8, or out of git`);
      continue;
    }
    const head = (lines) => text.split("\n").slice(0, lines).join("\n");
    if (f.startsWith(`${INPUTS}/`) && path.basename(f) !== "README.md") {
      const h = head(8);
      if (!OURS.test(h) || PAGE_DUMP.test(h)) {
        if (!known) out.push(`${shown(f)}: no provenance line of our own in its first eight lines (${PAGE_DUMP.test(h) ? "a page dump of somebody's document" : "names no team of ours"}): record whose text it is (whose, title, date, source, sha256, where it lies) and keep the text out of git`);
        continue;
      }
    }
    if (bytes.length > LIMIT) {
      const h = head(12);
      const dump = PAGE_DUMP.test(h);
      const outside = OUTSIDE_AUTHOR.test(h) && !OURS.test(h);
      if ((dump || outside) && !known) out.push(`${shown(f)}: over 20 KB and ${dump ? "a page dump of somebody's document" : "its first lines name an outside author and nobody of ours"}: a third party's publication is recorded, never copied`);
    }
  }
  return out;
}

test("the tracked tree and what is staged hold no third party's publication", () => {
  assert.deepEqual(faults(REPO, listFiles(REPO), RECORDED_BEFORE_THE_RULE), []);
});

test("every file recorded before the rule is still where the list says, so the list cannot rot", { skip: OVERRIDDEN && "another repository: the list is Iron-Flow's own" }, () => {
  for (const f of RECORDED_BEFORE_THE_RULE.keys()) assert.ok(existsSync(path.join(REPO, f)), `${f} is listed as recorded before the rule but is gone: take it off the list`);
});

test("a planted copy is refused by name, in Inputs and anywhere over 20 KB; our own input passes", () => {
  const root = mkdtempSync(path.join(tmpdir(), "third-party-texts-"));
  try {
    execFileSync("git", ["-C", root, "init", "-q"]);
    mkdirSync(path.join(root, INPUTS), { recursive: true });
    mkdirSync(path.join(root, "docs/research"), { recursive: true });
    writeFileSync(path.join(root, INPUTS, "vendor-catalogue.md"), "# Some Vendor GmbH: the app catalogue\n\nHerausgeber: Some Vendor GmbH\n\n" + "x ".repeat(100));
    writeFileSync(path.join(root, INPUTS, "paper.txt"), "\n=== PAGE 1 ===\nSeite 1 von 9\n" + "y ".repeat(100));
    writeFileSync(path.join(root, INPUTS, "ours.md"), "> **Source:** team input received 2026-12-20 (cross-team). Stored verbatim.\n\n# Our plan\n" + "z ".repeat(100));
    writeFileSync(path.join(root, "docs/research/big-dump.txt"), "\n=== PAGE 1 ===\nSeite 1 von 55\n" + "w ".repeat(LIMIT));
    writeFileSync(path.join(root, "docs/research/big-paper.md"), "# A white paper\n\nPublished by Somebody Inc.\n\n" + "v ".repeat(LIMIT));
    writeFileSync(path.join(root, "docs/research/big-ours.md"), "# Our long design\n\nAI text, 2026-12-20. Herausgeber of the quoted act: the ministry.\n\n" + "u ".repeat(LIMIT));
    writeFileSync(path.join(root, "docs/research/small-paper.md"), "# A short note\n\nPublished by Somebody Inc.\n\nshort");
    writeFileSync(path.join(root, "docs/research/untracked-dump.txt"), "\n=== PAGE 1 ===\nSeite 1 von 9\n" + "t ".repeat(LIMIT));
    execFileSync("git", ["-C", root, "add", "--", INPUTS, "docs/research/big-dump.txt", "docs/research/big-paper.md", "docs/research/big-ours.md", "docs/research/small-paper.md"]);
    const got = faults(root, listFiles(root), new Map());
    const names = got.map((g) => g.split(":")[0]).sort();
    assert.deepEqual(names, [`${INPUTS}/paper.txt`, `${INPUTS}/vendor-catalogue.md`, "docs/research/big-dump.txt", "docs/research/big-paper.md"]);
    assert.match(got.find((g) => g.startsWith(`${INPUTS}/vendor-catalogue.md`)), /names no team of ours/);
    assert.match(got.find((g) => g.startsWith(`${INPUTS}/paper.txt`)), /page dump/);
    assert.match(got.find((g) => g.startsWith("docs/research/big-paper.md")), /outside author/);
    assert.ok(!got.some((g) => g.startsWith("docs/research/untracked-dump.txt")), "an untracked file is not looked at");
    const recorded = new Map([["docs/research/big-dump.txt", "recorded before the rule, for the test"]]);
    assert.ok(!faults(root, listFiles(root), recorded).some((g) => g.startsWith("docs/research/big-dump.txt")), "a file recorded before the rule is not refused");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("a planted copy is refused whatever its name, its encoding or its place, and what cannot be read is a fault", () => {
  const root = mkdtempSync(path.join(tmpdir(), "third-party-texts-names-"));
  try {
    execFileSync("git", ["-C", root, "init", "-q"]);
    const paper = "# Ein Papier\n\nHerausgeber: Some Vendor GmbH\n\n" + "v ".repeat(LIMIT);
    const names = ["übersicht.md", 'a "quoted" name.md', "a\ttab.txt", "back\\slash.md", "line\nbreak.md", " blank.md", "wide.txt", "wide-be.txt", "latin.txt", "gone.md"];
    for (const name of names) writeFileSync(path.join(root, name), paper);
    writeFileSync(path.join(root, "wide.txt"), Buffer.from("\ufeff" + paper, "utf16le"));
    writeFileSync(path.join(root, "wide-be.txt"), Buffer.from("\ufeff" + paper, "utf16le").swap16());
    writeFileSync(path.join(root, "latin.txt"), Buffer.from("© Some Vendor GmbH für alle\n\n" + "v ".repeat(LIMIT), "latin1"));
    writeFileSync(path.join(root, "zeros.txt"), Buffer.concat([Buffer.from("a\0b\0\0"), Buffer.alloc(LIMIT, "v ")]));
    writeFileSync(path.join(root, "ours-ü.md"), "# Our long design\n\nAI text, 2026-12-20.\n\n" + "u ".repeat(LIMIT));
    symlinkSync("nowhere.md", path.join(root, "link.md"));
    execFileSync("git", ["-C", root, "add", "-A"]);
    rmSync(path.join(root, "gone.md")); // git holds it, whatever this folder shows
    const got = faults(root, listFiles(root), new Map());
    for (const name of names) assert.ok(got.some((g) => g.startsWith(`${JSON.stringify(name).slice(1, -1)}: over 20 KB`)), `${JSON.stringify(name)} is refused: ${got.join(" | ").slice(0, 900)}`);
    assert.ok(got.some((g) => g.startsWith("zeros.txt: cannot be read as text")), "a text that is none is named");
    assert.equal(got.length, names.length + 1, got.join("\n"));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// An open repository names itself in THIRD_PARTY_TEXTS_REPO (its CI step and its pre-push hook). Nothing was recorded before
// the rule there, so a copy of a file Iron-Flow recorded is refused like any other. Run in a child, which this test skips, so the child
// does not start a child of its own.
test("THIRD_PARTY_TEXTS_REPO points the check at another repository, where nothing was recorded before the rule", { skip: OVERRIDDEN && "the child run" }, () => {
  const root = mkdtempSync(path.join(tmpdir(), "third-party-texts-repo-"));
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT; // set by node --test for its own children; the run here is a run of its own, with its own exit code
  const run = (repo) => spawnSync(process.execPath, ["--test", fileURLToPath(import.meta.url)], { encoding: "utf8", env: { ...env, THIRD_PARTY_TEXTS_REPO: repo } });
  try {
    const repo = (name, files) => {
      const dir = path.join(root, name);
      mkdirSync(dir);
      execFileSync("git", ["-C", dir, "init", "-q"]);
      for (const [rel, text] of Object.entries(files)) {
        mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
        writeFileSync(path.join(dir, rel), text);
      }
      execFileSync("git", ["-C", dir, "add", "--", ...Object.keys(files)]);
      return dir;
    };
    const clean = run(repo("clean", { "README.md": "# A library\n\nOur own words.\n" }));
    assert.equal(clean.status, 0, clean.stdout + clean.stderr);
    const dump = run(repo("dump", { "docs/notes.txt": "\n=== PAGE 1 ===\nSeite 1 von 9\n" + "w ".repeat(LIMIT) }));
    assert.notEqual(dump.status, 0, dump.stdout);
    assert.match(dump.stdout, /docs\/notes\.txt: over 20 KB and a page dump/);
    const [recordedHere] = RECORDED_BEFORE_THE_RULE.keys();
    const copied = run(repo("copied", { [recordedHere]: "\n=== PAGE 1 ===\nSeite 1 von 3\n" }));
    assert.notEqual(copied.status, 0, copied.stdout);
    assert.ok(copied.stdout.includes(`${recordedHere}: no provenance line of our own`), copied.stdout);
    // Iron-Flow's further names for its own side say nothing in another repository: they excuse no text there, and do here
    assert.ok(HOUSE.names.length > 0);
    for (const [n, name] of HOUSE.names.entries()) {
      const files = { "docs/paper.md": `# A paper\n\nPublished by Somebody Inc., read by ${name}\n\n${"v ".repeat(LIMIT)}` }, dir = repo(`named-${n}`, files);
      assert.deepEqual(faults(dir), [], `${name} names our own side in Iron-Flow`);
      const named = run(dir);
      assert.notEqual(named.status, 0, `${name} excuses a text in another repository`);
      assert.match(named.stdout, /docs\/paper\.md: over 20 KB and its first lines name an outside author/);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
