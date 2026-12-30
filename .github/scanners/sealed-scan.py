"""The sealed-text scanner: does what a push publishes repeat a sealed text?

    python3 -I sealed-scan.py scan <revision or range> [<repository>]   (the repository: default, the checkout of the current folder)
    python3 -I sealed-scan.py judge <range> '<path>:<line> (commit <12 digits>)' <judge> [<repository>]
    python3 -I sealed-scan.py judge <range> 'the file name <path> (commit <12 digits>)' <judge> [<repository>]
    python3 -I sealed-scan.py judge ... --said-by <40 digits of a commit>:<path>   (a line no line at the base says: its witness)
    python3 -I sealed-scan.py selftest

The sealed texts (findings and notes that may not be published) lie in ONE folder outside every repository. WQ_SEALED_REFS names it,
and nothing else does: no file, hook, commit or message names that folder, nothing here is a word of it, and this scan never prints its
place, the names of its files or a word of them. It prints numbers only: ref<i> (a file's place in the sorted folder), unit<j>, the
places in the range and counts; a printed file name has every marked token of the set masked.

What it reads is what secret-scan.sh reads (range_lines.py, beside this file): every added line of every commit and of the range's
net diff, every part of a packed file, every file name, every commit message and what a commit's
other headers say (a merged signed tag, a signature), but not who made it. A bare revision reads the root commit too: the
first push of a repository is scanned by a bare revision (never <root>..HEAD, which leaves the root out).

How it compares: each reference file is cut into units, a JSON file into the items of its longest list of objects, a text at its
headings, numbered items and bullets and, where level-3 headings carry an id (### F3), into those sections as well. A place repeats
a unit when it shares 3 or more runs of five words with it, or holds 2 or more of its marked tokens (a `quoted` run, a path, a file
name, a CamelCase or UPPER_SNAKE name, a host:port; 6 characters or more each). A file name is cut whole, with the dotted parts
before its kind, so the tail of a longer name is no name of its own; a protocol with its version (capitals, a slash, a number)
is no path. A glob names a kind of file, no file: a name a place holds only after a glob's star (`*.test.mjs`) is no
mark of its own there.

The kit is no sealed text. This repository and Iron-Flow carry a scan kit of the same files, each its own copy (KIT: where an open
repository holds them and where Iron-Flow does), so a sealed note that reviews the kit would make every one of them repeat it:
 - a name of the kit (a path of KIT, a part of one, a file name of one) is no marked token;
 - one name is one mark, however the note cuts it: a token found only inside a name of the kit, or inside a longer token of the same
   unit, is part of that one. A quoted run with spaces keeps a path, a name or an address inside it as marks of their own, so a
   quoted command repeated with the host it calls is still two;
The kit's text itself is compared like any other: a sealed note written into the kit is found there.

WQ_SEALED_PUBLIC_RUNS: a file on the machine, outside every repository and beside the set (never in its folder), of public lines,
one a line, that a sealed note happens to use: a run of five words of such a line is no run of a unit. This file holds none of
them, so nothing published says which. Unset: no run is left out, the stricter scan, and the scan says so. Named, but missing,
unreadable, no file, inside a git worktree or inside the folder of the set: the scan is refused. Counted, never printed.

WQ_SEALED_JUDGED: a file on the machine, outside every repository and never in the folder of the set, mode 600, of places a judge has
read and found harmless: a public name can be a marked token too, and a line that holds two of them repeats a unit without saying
what the unit says. This is no list of allowed names. An entry, one JSON object a line, holds one commit, one path, a hash (`found`)
of the line or the name together with the marked tokens it shares and their units, who judged it, its `kind` (line or name) and its
witness (`said_by`, empty where the base is the witness; an entry without these two keys is one of a line judged by the base).
`judge` writes one, for a place written as the scan prints it: somebody who has read the place and did not make the commit; in doubt
it stays blocked. It is left out only while
all of this holds:
 - it is a line of a file, or a file name. A commit message, a part of a packed file and what only the net diff holds are never left
   out, nor a file, or a line of one, whose name holds a character nobody sees or bytes that are no text;
 - it repeats marked tokens only: a place that shares one run of five words with any unit is never left out;
 - the line or the name, its tokens and the units they belong to are the ones judged: one word or one token more is another place, a
   renamed file too;
 - it says nothing new. A line: for every unit it repeats, ONE line of a file at the base of the range already holds all the tokens it
   shares with that unit. A name: ONE path at the base holds all the tokens it shares with its units (itself, where the range changes
   that file). Two published names that stand together for the first time are new: no entry is written, and one written by hand is
   refused;
 - or, for a line of a slim branch, whose base holds no such line, its witness holds: `said_by` names a commit that a branch of origin
   holds (as this repository last fetched it) and a file in it ONE line of which holds all the tokens the line shares with its units,
   together. A local branch, a tag, a commit of the range and a commit made on one are no witness. It is looked at in every scan;
 - every commit of the range that adds that line to that path, or adds or changes the file of that name, has an entry of its own.
The scan says how many places it left out, and names by its number an entry whose place its commit no longer holds that way, whose
witness does not hold, or whose commit is not in the range: with one of those it never ends clean.
Unset: nothing is left out, the stricter scan. Named, but missing,
unreadable, no file, open to others, of another owner, inside a repository or the folder of the set, or holding an entry that is none,
one twice, or one whose judge the commit names as its author or committer: the scan is refused. So it is over anything but a range
<base>..<head> whose base a branch of origin holds: a bare revision, the first push of a repository, has no judged place.

WQ_SEALED_SKIP: name prefixes of files in the folder that are no reference (space-separated); counted, never printed.
Before every scan the scanner tests itself (the checker is checked first): a planted folder and planted repositories,
made while it runs, so no planted text stands in this file. No variable leaves that test out: only the self-test's own runs do, with
--planted as the first word, and they end in PLANTED RUN and a number, never in SEALED CLEAN.

Exit 0: SEALED CLEAN. 1: SEALED FOUND SOMETHING: do not push. 2: SCAN REFUSED: WQ_SEALED_REFS unset, missing, no folder, inside a git
worktree, holding no file or no unit to compare; a range git cannot resolve; the self-test does not hold; the scan could not run.
"""
import collections
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True      # a scan leaves the checkout as it found it
from range_lines import added, as_made, messages, names, packed, printable  # noqa: E402  the one reader of a range, beside this file

WORD = re.compile(r"[a-z0-9]+(?:[._/:-][a-z0-9]+)*")
TOK = [r"`([^`]{4,})`", r"\b[\w-]+/[\w./-]{3,}",
       r"\b[\w-]{3,}(?:\.[\w-]+)*\.(?:java|ya?ml|md|mjs|js|ts|tsx|py|sh|sql|json|xml|conf|properties|toml|env)\b",
       r"\b[A-Z][a-z]+(?:[A-Z][a-z0-9]+){2,}\b", r"\b[A-Z][A-Z0-9]*_[A-Z0-9_]{3,}\b", r"\b[\w.-]+:\d{2,5}\b"]
SHAPE = re.compile("|".join(TOK[1:]))
VERSION = re.compile(r"[A-Z]{2,}/\d+(?:\.\d+)*")   # a protocol and its version: no path
GLOB = re.compile(r"\*\.[\w-]+(?:\.[\w-]+)*")   # a glob's star, its dot and the kind of file after it: no file name
SHINGLE, SHARED_SHINGLES, SHARED_TOKENS, SHORTEST_TOKEN = 5, 3, 2, 6
# The scan kit, both layouts: where an open repository holds each file, and where Iron-Flow does.
KIT = (".github/workflows/scans.yml", "scripts/security/split-scanners/scans.yml",
       ".githooks/pre-push", "scripts/security/split-scanners/pre-push",
       ".github/scanners/secret-scan.sh", ".claude/skills/commit-push/secret-scan.sh",
       ".github/scanners/range_lines.py", ".claude/skills/commit-push/range_lines.py",
       ".github/scanners/planted.py", ".claude/skills/commit-push/planted.py",
       ".github/scanners/sealed-scan.py", ".claude/skills/commit-push/sealed-scan.py",
       ".github/scanners/third-party-texts.test.mjs", "apps/web/tests/harness/third-party-texts.test.mjs",
       "docs/registry/places.yaml")
CUT = re.compile(r"^(#{1,4}\s|\d+\.\s|- |\* )")
ID_HEADING = re.compile(r"^###\s*([A-Z]+\d+)\b")
H3 = re.compile(r"^###\s")
SHOWN = 12
MAKER = re.compile(r"^(?:author|committer) (.*?) ?<(.*)> ", re.M)
JUDGED = "WQ_SEALED_JUDGED"
ENTRY = {"commit": re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}"), "path": re.compile(r".+", re.S), "found": re.compile(r"[0-9a-f]{64}"),
         "judge": re.compile(r"\S(?:.*\S)?"), "kind": re.compile(r"line|name"), "said_by": re.compile(r".*", re.S)}
BEFORE = {"kind": "line", "said_by": ""}   # what an entry says that was written before it had these keys
WITNESS = re.compile(r"([0-9a-f]{40}|[0-9a-f]{64}):(?!/|\.{1,2}/)(.+)", re.S)   # git reads a path after ./ or ../ from the folder it runs in
NAME = "the file name "


class Refused(Exception):
    pass


def shingles(s):
    w = WORD.findall(s.lower())
    return {" ".join(w[i:i + SHINGLE]) for i in range(len(w) - SHINGLE + 1)}


def tokens(s):
    out = set()
    for p in TOK:
        for m in re.finditer(p, s):
            t = (m.group(1) if m.groups() else m.group(0)).strip()
            if len(t) >= SHORTEST_TOKEN and not VERSION.fullmatch(t):
                out.add(t)
    return out


def kit_names():
    """Every name of the kit: each path of KIT, each run of its parts that holds a / or a dot, each file name; also without a leading dot."""
    out = set()
    for path in KIT:
        parts = path.split("/")
        for i in range(len(parts)):
            for j in range(i + 1, len(parts) + 1):
                run = "/".join(parts[i:j])
                out.update(name for name in (run, run.lstrip(".")) if "/" in name or "." in name or j == len(parts))
    return out


KIT_NAMES = kit_names()
KIT_NAME = re.compile("|".join(re.escape(n) for n in sorted(KIT_NAMES, key=len, reverse=True) if len(n) >= SHORTEST_TOKEN))


def of_the_kit(token):
    return token.strip().removeprefix("./").strip("/") in KIT_NAMES


def marks_in(found, text):
    """How many of one unit's tokens found in a place stand in it as marks of their own: one name is one mark however it is cut."""
    kit = [m.span() for m in KIT_NAME.finditer(text)] + [m.span() for m in GLOB.finditer(text)]
    at = {x: [m.span() for m in re.finditer(re.escape(x), text)] for x in found}
    own = 0
    for x in found:
        holders = list(kit)
        for y in found:
            if len(y) > len(x) and x in y and (not re.search(r"\s", y) or not SHAPE.search(x)):
                holders += at[y]
        own += any(not any(a <= s and e <= b for a, b in holders) for s, e in at[x])
    return own


def strings_of(o):
    if isinstance(o, str):
        yield o
    elif isinstance(o, dict):
        for v in o.values():
            yield from strings_of(v)
    elif isinstance(o, list):
        for v in o:
            yield from strings_of(v)


def units(raw, name):
    """The texts one reference file is cut into."""
    if name.endswith(".json"):
        try:
            o = json.loads(raw)
        except ValueError:
            return [raw]
        best = []

        def walk(x):
            nonlocal best
            if isinstance(x, list) and len(x) > len(best) and all(isinstance(i, dict) for i in x):
                best = x
            for v in (x.values() if isinstance(x, dict) else x if isinstance(x, list) else ()):
                walk(v)

        walk(o)
        return ["\n".join(strings_of(it)) for it in best] if best else ["\n".join(strings_of(o))]
    parts, buf = [], []
    for line in raw.split("\n"):
        if CUT.match(line) and buf:
            parts.append("\n".join(buf))
            buf = []
        buf.append(line)
    if buf:
        parts.append("\n".join(buf))
    sections, current, buf = [], None, []
    for line in raw.split("\n"):
        m = ID_HEADING.match(line)
        if m or H3.match(line):
            if current:
                sections.append("\n".join(buf))
            current, buf = (m.group(1) if m else None), []
        elif current:
            buf.append(line)
    if current:
        sections.append("\n".join(buf))
    return parts + sections


def reference_units():
    """[[(unit number, shingles, tokens), ...] per reference file], how many files WQ_SEALED_SKIP left out, and how many public runs
    WQ_SEALED_PUBLIC_RUNS left out (None: it is not set)."""
    folder = os.environ.get("WQ_SEALED_REFS", "")
    if not folder:
        raise Refused("WQ_SEALED_REFS names no folder: the sealed reference set lies on the machine only, and the scan does not run "
                      "without it")
    if not os.path.isdir(folder):
        raise Refused("the folder WQ_SEALED_REFS names is missing, or is no folder")
    inside = subprocess.run(["git", "-C", folder, "rev-parse", "--is-inside-work-tree"], capture_output=True, text=True)
    if inside.returncode == 0 and inside.stdout.strip() == "true":
        raise Refused("the folder WQ_SEALED_REFS names lies inside a git worktree: a commit or a push of that repository would carry "
                      "the set out. Keep it in a folder with no repository above it")
    skip = tuple(os.environ.get("WQ_SEALED_SKIP", "").split())
    files = sorted(f for f in os.listdir(folder) if os.path.isfile(os.path.join(folder, f)))
    kept = [f for f in files if not (skip and f.startswith(skip))]
    if not kept:
        raise Refused(f"the folder WQ_SEALED_REFS names holds no reference file ({len(files)} left out by WQ_SEALED_SKIP)")
    public = public_runs(folder)
    refs = []
    for f in kept:
        with open(os.path.join(folder, f), encoding="utf-8", errors="replace") as h:
            refs.append([(j, shingles(text) - (public or set()), {x for x in tokens(text) if not of_the_kit(x)})
                         for j, text in enumerate(units(h.read(), f))])
    if not any(sh or tk for ref in refs for _, sh, tk in ref):
        raise Refused("the folder WQ_SEALED_REFS names holds no unit to compare (no run of five words, no marked token): a check "
                      "over nothing proves nothing")
    return refs, len(files) - len(kept), None if public is None else len(public)


def public_runs(folder):
    """The runs of five words of the public lines WQ_SEALED_PUBLIC_RUNS names, or None when it names nothing."""
    path = os.environ.get("WQ_SEALED_PUBLIC_RUNS", "")
    if not path:
        return None
    if not os.path.isfile(path):
        raise Refused("the file WQ_SEALED_PUBLIC_RUNS names is missing, or is no file")
    if os.path.realpath(os.path.dirname(os.path.abspath(path))) == os.path.realpath(folder):
        raise Refused("the file WQ_SEALED_PUBLIC_RUNS names lies inside the folder WQ_SEALED_REFS names, where it would be a reference: "
                      "keep it beside that folder")
    held = subprocess.run(["git", "-C", os.path.dirname(os.path.abspath(path)), "rev-parse", "--is-inside-work-tree"],
                          capture_output=True, text=True)
    if held.returncode == 0 and held.stdout.strip() == "true":
        raise Refused("the file WQ_SEALED_PUBLIC_RUNS names lies inside a git worktree: a commit or a push of that repository would "
                      "carry it out, and with it what a sealed note uses")
    try:
        with open(path, encoding="utf-8") as h:
            return set().union(*(shingles(line) for line in h.read().split("\n")))
    except (OSError, UnicodeDecodeError):
        raise Refused("the file WQ_SEALED_PUBLIC_RUNS names cannot be read") from None


def judged_file():
    """The path WQ_SEALED_JUDGED names, or None; refused where a repository could carry it out or the set lies."""
    path = os.path.abspath(os.environ.get(JUDGED, "")) if os.environ.get(JUDGED) else ""
    if not path:
        return None
    folder, refs = os.path.dirname(os.path.realpath(path)), os.path.realpath(os.environ.get("WQ_SEALED_REFS", ""))
    if os.path.commonpath([folder, refs]) == refs:
        raise Refused(f"the file {JUDGED} names lies inside the folder WQ_SEALED_REFS names: keep it beside that folder")
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    if subprocess.run(["git", "-C", folder, "rev-parse", "--git-dir"], capture_output=True, env=env).returncode == 0:
        raise Refused(f"the file {JUDGED} names lies inside a git repository, which could carry it out")
    return path


def judged_entries(path):
    """The entries of the file WQ_SEALED_JUDGED names, in their order: [(commit, path, found, judge, kind, said_by), ...]."""
    try:
        with open(os.open(path, os.O_RDONLY | os.O_NONBLOCK), encoding="utf-8") as h:
            held = os.fstat(h.fileno())
            if not stat.S_ISREG(held.st_mode) or stat.S_IMODE(held.st_mode) & 0o177 or held.st_uid != os.geteuid():
                raise Refused(f"the file {JUDGED} names is no file of its owner alone: mode 600, by the user who scans")
            read = [json.loads(line) for line in h if line.strip()]
    except (OSError, ValueError):
        raise Refused(f"the file {JUDGED} names is missing or cannot be read") from None
    out = []
    for n, one in enumerate(read, 1):
        if isinstance(one, dict) and set(one) == set(ENTRY) - set(BEFORE):
            one = {**one, **BEFORE}
        if not isinstance(one, dict) or set(one) != set(ENTRY) or not all(isinstance(one[k], str) and p.fullmatch(one[k]) for k, p in ENTRY.items()):
            raise Refused(f"entry {n} of the file {JUDGED} names is none")
        if one["said_by"] and one["kind"] == "name":
            raise Refused(f"entry {n} of the file {JUDGED} names is of a file name and has a said_by: a file name has no witness but the base of the range")
        if one["said_by"] and not WITNESS.fullmatch(one["said_by"]):
            raise Refused(f"entry {n} of the file {JUDGED} names has a malformed said_by: a witness is written <the 40 digits of a commit>:<path>")
        out.append(tuple(one[k] for k in ENTRY))
    if len({place_of(one) for one in out}) != len(out):
        raise Refused(f"the file {JUDGED} names holds an entry twice")
    return out


def place_of(entry):
    """What an entry judges: (commit, path, found, kind)."""
    return (*entry[:3], entry[4])


def published_base(rng):
    """The base of a range <base>..<head>, where a branch of origin holds it: a judged place is for a push onto what is published."""
    base, _, head = rng.partition("..")
    if not base or not head or head.startswith("."):
        raise Refused("a judged place needs a range <base>..<head>")
    on = subprocess.run(["git", "for-each-ref", "--contains", base, "refs/remotes/origin"], capture_output=True, text=True)
    if on.returncode != 0 or not on.stdout.strip():
        raise Refused("the base of the range is on no branch of origin: a judged place is for a push onto what is published")
    return base


def says_nothing_new(shared, base):
    """Whether for each of these lists of marked tokens one line of a file at the base holds them all."""
    for marks in shared:
        r = subprocess.run(["git", "grep", "-I", "-h", "-F", "-e", max(marks, key=len), base, "--"], capture_output=True, text=True, errors="replace")
        if r.returncode > 1:
            raise Refused("git cannot search the base of the range")
        if not any(all(x in line for x in marks) for line in r.stdout.split("\n")):
            return False
    return True


def name_says_nothing_new(shared, base):
    """Whether one path of the tree at the base holds all of these lists of marked tokens together; the name itself is one that does."""
    r = subprocess.run(["git", "ls-tree", "-r", "-z", "--name-only", "--full-tree", base], capture_output=True)
    if r.returncode != 0:
        raise Refused("git cannot read the tree at the base of the range")
    marks = set().union(*shared)
    return any(all(x in path for x in marks) for path in r.stdout.decode("utf-8", "replace").split("\0"))


def why_new(kind, shares, base):
    """None where the base of the range says already what this place shares with its units, else what it does not hold."""
    if kind == "line":
        if not says_nothing_new(shares, base):
            return "no line at the base of the range holds all that this line shares with a unit"
        return None
    if not name_says_nothing_new(shares, base):
        return "no one path at the base of the range holds all that this name shares with its units"
    return None


def witness_holds(said_by, shared, commits):
    """Whether origin says already what these lists of marked tokens say together: said_by names a commit that a branch of origin holds and
    that no commit of the range is part of, and a file in it ONE line of which holds them all. Read as published (as_made), and no name
    under refs/remotes/origin that only points to another ref."""
    commit, path = WITNESS.fullmatch(said_by).groups()
    read = lambda *argv: subprocess.run(["git", *argv], capture_output=True)   # noqa: E731
    if read("cat-file", "-t", commit).stdout.strip() != b"commit":
        return False
    on = read("for-each-ref", "--format=%(if)%(symref)%(then)%(else)held%(end)", "--contains", commit, "refs/remotes/origin")
    before = read("rev-list", commit)
    if on.returncode != 0 or b"held" not in on.stdout.split() or before.returncode != 0 or commits & set(before.stdout.decode().split()):
        return False
    held = read("cat-file", "blob", f"{commit}:{path}")
    marks = set().union(*shared)
    return held.returncode == 0 and b"\0" not in held.stdout and any(
        all(x in line for x in marks) for line in held.stdout.decode("utf-8", "replace").split("\n"))


def made_by(commit, judge):
    """Whether the commit names the judge as its author or its committer, by name or address: as git turns the names from the encoding the
    commit says, and as their bytes stand."""
    said = subprocess.run(["git", "log", "-1", "--format=%an%n%ae%n%cn%n%ce", commit, "--"], capture_output=True, text=True, encoding="utf-8", errors="replace")
    whole = subprocess.run(["git", "cat-file", "commit", commit], capture_output=True, text=True, encoding="utf-8", errors="replace").stdout
    makers = [one for pair in MAKER.findall(whole.split("\n\n", 1)[0]) for one in pair]
    return said.returncode == 0 and judge.casefold() in (one.casefold() for one in (*said.stdout.split("\n"), *makers))


def found_in(text, shared, refs):
    """The hash an entry binds: the line, and for every unit it repeats the tokens of that unit and the ones the line shares."""
    return hashlib.sha256(json.dumps([text, sorted([sorted(refs[i][j][2]), sorted(xs)] for (i, j), xs in shared.items())]).encode()).hexdigest()


def readable(path):
    """Whether a judge can tell a name by what the scan prints: no character nobody sees, no bytes that are no text (two such names read alike)."""
    return path.isprintable() and "\ufffd" not in path


def adders(rng):
    """{(path, line): {commit: its line number, ...}} of every line a commit of the range adds to a file whose name can be read."""
    out = collections.defaultdict(dict)
    for c, path, n, text in added(rng):
        if c and readable(path):
            out[path, text].setdefault(c, n)
    return out


def named(rng):
    """{path: {commit: None, ...}} of every file name that can be read and that a commit of the range adds or changes."""
    out = collections.defaultdict(dict)
    for c, path in names(rng):
        if c and readable(path):
            out[path][c] = None
    return out


def places(rng):
    """(prefix, path, suffix, text) of everything the range carries out, each text of a path once."""
    seen = set()
    at = lambda c: f"commit {c[:12]}" if c else "net diff of the range"   # noqa: E731
    for c, path, n, text in added(rng):
        if (path, text) not in seen:
            seen.add((path, text))
            yield "", path, f":{n} ({at(c)})", text
    for c, path, name, n, text in packed(rng):
        if name is not None and (f"{path}!{name}", text) not in seen:   # a packed file nobody opens here: secret-scan.sh names it
            seen.add((f"{path}!{name}", text))
            yield "", f"{path}!{name}", f":{n} ({at(c)})", text
    for c, path in names(rng):
        if (path, None) not in seen:
            seen.add((path, None))
            yield NAME, path, f" ({at(c)})", path
    for c, text in messages(rng):
        yield from ((f"commit {c[:12]} message:{n}", "", "", line) for n, line in enumerate(text.split("\n"), 1))


def scan(rng, repo, asked=None, planted=False):
    """The scan of the range; with asked, (a place as the scan prints it, its judge, its witness or None), that place's entry is written instead.
    planted: a run the self-test makes; it leaves the self-test out and never says the words a push waits for."""
    refs, skipped, public = reference_units()
    book = judged_file()
    if asked and book is None:
        raise Refused(f"{JUDGED} names no file to write the entry to")
    entries = [] if book is None or (asked and not os.path.lexists(book)) else judged_entries(book)
    os.chdir(repo)
    if subprocess.run(["git", "rev-list", "--count", rng], capture_output=True).returncode != 0:
        raise Refused(f"git cannot resolve the range '{rng}' in this repository")
    base = published_base(rng) if book else None
    if not planted and selftest(os.path.abspath(__file__)) != 0:
        print("SCAN REFUSED: the sealed scan does not pass its own test on this machine; do not push")
        return 2
    by_shingle, by_token = collections.defaultdict(list), collections.defaultdict(list)
    for i, ref in enumerate(refs):
        for j, sh, tk in ref:
            for s in sh:
                by_shingle[s].append((i, j))
            for x in tk:
                by_token[x].append((i, j))
    any_token = re.compile("|".join(re.escape(x) for x in sorted(by_token, key=len, reverse=True))) if by_token else None
    mask = lambda p: printable(any_token.sub("***", p) if any_token else p)   # noqa: E731
    if any(made_by(c, judge) for c, _, _, judge, _, _ in entries):
        raise Refused(f"an entry of the file {JUDGED} names is judged by the author or committer of its commit")
    known = {place_of(one): n for n, one in enumerate(entries, 1)}
    lines, file_names = (adders(rng), named(rng)) if book else ({}, {})
    commits = set(subprocess.run(["git", "rev-list", rng], capture_output=True, text=True, check=True).stdout.split()) if book else set()
    met, unwitnessed, met_places, wanted = set(), set(), 0, {}
    hits, read = collections.defaultdict(list), 0
    for prefix, path, suffix, text in places(rng):
        read += 1
        s_count, t_count = collections.Counter(), collections.Counter()
        for s in shingles(text):
            s_count.update(by_shingle.get(s, ()))
        found = collections.defaultdict(list)
        if any_token is not None and any_token.search(text):
            for x, keys in by_token.items():
                if x in text:
                    for key in keys:
                        found[key].append(x)
            t_count.update({key: marks_in(xs, text) for key, xs in found.items()})
        repeated = {key for key in set(s_count) | set(t_count) if s_count[key] >= SHARED_SHINGLES or t_count[key] >= SHARED_TOKENS}
        shown = [f"{prefix}{mask(path)}{suffix}"]
        kind, said = None, {}
        if repeated and book and not s_count:   # marked tokens only: a line of a file, or a file name
            if not prefix and (path, text) in lines:
                kind, said = "line", lines[path, text]
            elif prefix == NAME and path in file_names:
                kind, said = "name", file_names[path]
        if kind:
            what = found_in(text, {key: found[key] for key in repeated}, refs)
            says = lambda name, c: prefix + name + (f":{said[c]}" if kind == "line" else "") + f" (commit {c[:12]})"   # noqa: E731
            shares = [found[key] for key in repeated]
            wanted.update({(c, path, what, kind): ({says(mask(path), c), says(path, c)}, shares) for c in said})
            left = {c: known[c, path, what, kind] for c in said if (c, path, what, kind) in known}
            by_base = [n for n in left.values() if not entries[n - 1][5]]
            new = why_new(kind, shares, base) if by_base else None
            if new:
                raise Refused(f"entry {min(by_base)} of the file {JUDGED} names is of a {'line' if kind == 'line' else 'file name'} "
                              f"that says something new: {new}")
            for c, n in list(left.items()):
                if n not in by_base and not witness_holds(entries[n - 1][5], shares, commits):
                    unwitnessed.add(n)
                    del left[c]
            met |= set(left.values())
            shown = [says(mask(path), c) for c in said if c not in left]
            met_places += len(left)
        for key in repeated:
            hits[key] += [f"{one} [s{s_count[key]} t{t_count[key]}]" for one in shown]
    hits = {key: where for key, where in hits.items() if where}
    if asked:
        return write_entry(book, known, [(*key, shares) for key, (names, shares) in wanted.items() if asked[0] in names], asked[1], asked[2], base, commits)
    n_units = sum(1 for ref in refs for _, sh, tk in ref if sh or tk)
    print(f"{len(refs)} reference file(s), {skipped} left out by WQ_SEALED_SKIP, {n_units} units to compare; {read} places read in {rng}")
    print("WQ_SEALED_PUBLIC_RUNS is not set: no public run is left out, the stricter scan" if public is None else
          f"{public} public run(s) of five words left out (WQ_SEALED_PUBLIC_RUNS)")
    print(f"{JUDGED} is not set: no judged place is left out, the stricter scan" if book is None else
          f"{met_places} judged place(s) left out ({JUDGED})")
    outlived = 0
    for says, some in (("their commit does not hold their place that way any more: take them out",
                        [n for n, one in enumerate(entries, 1) if n not in met | unwitnessed and one[0] in commits]),
                       ("their witness (said_by) does not hold: no commit that a branch of origin holds outside this range says it on one line of "
                        "that file: take them out", sorted(unwitnessed)),
                       ("their commit is not in this range", [n for n, one in enumerate(entries, 1) if one[0] not in commits])):
        if some:
            outlived += len(some)
            print(f"   of the judged entries, number {', '.join(map(str, some))}: {says}")
    for (i, j), where in sorted(hits.items()):
        print(f"   ref{i} unit{j}: {len(where)} place(s): " + "; ".join(where[:SHOWN]) + (" ..." if len(where) > SHOWN else ""))
    print(f"{len(hits)} unit(s) repeated")
    if outlived and not hits:
        raise Refused("an entry that outlives its place is taken out before a push")
    print(f"PLANTED RUN: {1 if hits else 0}" if planted else "SEALED FOUND SOMETHING: do not push" if hits else "SEALED CLEAN")
    return 1 if hits else 0


def write_entry(book, known, keys, judge, said_by, base, commits):
    if len(keys) != 1:
        raise Refused("the range holds no such line of a file, and no such file name, written as the scan prints it, that repeats marked tokens and no run of five words")
    if not ENTRY["judge"].fullmatch(judge):
        raise Refused("an entry names who judged it")
    *place, shares = keys[0]
    if tuple(place) in known:
        raise Refused("that place is judged already")
    if made_by(place[0], judge):
        raise Refused("the author or committer of a commit judges no place of it")
    if said_by is not None and place[3] == "name":
        raise Refused("a file name has no witness but the base of the range")
    if said_by is not None and not WITNESS.fullmatch(said_by):
        raise Refused("a witness is written <the 40 digits of a commit>:<path>")
    if said_by and not witness_holds(said_by, shares, commits):
        raise Refused("the witness does not hold: it is a commit that a branch of origin holds, outside the range and not made on it, and a file "
                      "in it ONE line of which holds all that this line shares with its units")
    new = None if said_by else why_new(place[3], shares, base)
    if new:
        raise Refused(f"{new}: it says something new, and stays blocked")
    with os.fdopen(os.open(book, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600), "w", encoding="utf-8") as h:
        h.write(json.dumps(dict(zip(ENTRY, (*place[:3], judge, place[3], said_by or "")))) + "\n")
    print(f"1 judged place written, entry {len(known) + 1}")
    return 0


def made(seed, n=7):
    return "k" + hashlib.sha256(seed.encode()).hexdigest()[:n - 1]


def selftest(script):
    """A planted folder and planted repositories, read by `script` on this machine. 0: every check holds."""
    words, marks = [made(f"planted word {i}") for i in range(12)], [made(f"planted mark {i}", 9) for i in range(2)]
    call = f"{made('planted call', 9)} {made('planted folder', 9)}/{made('planted class', 9)}.java"   # a quoted run, a path in it
    pair = [made(f"planted pair {i}", 9) for i in range(2)]   # two names one path of the base holds
    checks = []
    with tempfile.TemporaryDirectory() as t:
        refs, repo, snapshot = os.path.join(t, "refs"), os.path.join(t, "repo"), os.path.join(t, "snapshot")
        note = f"# a planted note\n\n- {' '.join(words)}\n- two marks `{marks[0]}` and `{marks[1]}`\n- a call `{call}`\n- a pair `{pair[0]}` and `{pair[1]}`\n".encode()

        def git(where, *args):
            subprocess.run(["git", "-C", where, "-c", "user.name=planted", "-c", "user.email=planted@example.invalid", "-c", "commit.gpgsign=false",
                            "-c", "core.hooksPath=/dev/null", *args], check=True, capture_output=True)

        def put(where, rel, data):
            os.makedirs(os.path.dirname(os.path.join(where, rel)) or where, exist_ok=True)
            with open(os.path.join(where, rel), "wb") as f:
                f.write(data)

        zipped = io.BytesIO()
        with zipfile.ZipFile(zipped, "w") as z:
            z.writestr("inside.txt", " ".join(words[1:9]) + "\n")
        planted = {"docs/note.md": f"intro\nas said: {' '.join(words[2:10])}\n".encode(), "packed.zip": zipped.getvalue(),
                   f"{marks[0]}/{marks[1]}.txt": b"harmless\n", "docs/new.md": f"{marks[0]} beside {marks[1]}\n".encode(), "docs/run.md": f"run {call}\n".encode(),
                   f"{pair[0]}/{pair[1]}.md": b"harmless\n"}
        plain = os.path.join(t, "plain")
        for where in (repo, snapshot, plain):
            os.makedirs(where)
            subprocess.run(["git", "init", "-q", where], check=True, capture_output=True)
        put(repo, "a.txt", f"hello\nsee {call}\n".encode())
        put(repo, f"old/{pair[1]}-{pair[0]}.txt", b"harmless\n")
        git(repo, "add", "--", "a.txt", "old")
        git(repo, "commit", "-q", "-m", "start")
        git(repo, "tag", "start")
        put(repo, "a.txt", f"hello\nsee {call}\na harmless line\n".encode())
        git(repo, "commit", "-q", "-a", "-m", "clean")
        git(repo, "tag", "clean")
        git(repo, "update-ref", "refs/remotes/origin/main", "clean")   # a judged place needs a base that origin holds
        git(repo, "checkout", "-q", "--detach", "start")   # a line that says it, on a commit beside the range
        put(repo, "said.txt", f"{marks[1]} by {marks[0]}\n".encode())
        git(repo, "add", "--", "said.txt")
        git(repo, "commit", "-q", "-m", "said elsewhere")
        said_at = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
        git(repo, "checkout", "-q", "-")
        for rel, data in planted.items():
            put(repo, rel, data)
        git(repo, "add", "--", *planted)
        git(repo, "commit", "-q", "-m", f"planted\n\ntouches {marks[0]} and {marks[1]}")
        made_at = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
        git(repo, "rm", "-q", "--", *planted)      # gone again: only who reads every commit sees them
        git(repo, "commit", "-q", "-m", "gone")
        git(repo, "replace", made_at, "clean")     # git shows another commit here than a push sends: every plant below is behind it
        put(snapshot, "notes.txt", (" ".join(words[3:11]) + "\n").encode())
        git(snapshot, "add", "--", "notes.txt")
        git(snapshot, "commit", "-q", "-m", "snapshot")
        put(plain, "a.txt", b"hello\n")
        git(plain, "add", "--", "a.txt")
        git(plain, "commit", "-q", "-m", "plain")
        put(refs, "notes.md", note)
        put(repo, "inside/notes.md", note)      # a set a commit of that repository could carry out
        os.makedirs(os.path.join(t, "empty"))

        def run(rng, where, folder=refs, judged=None, *asked):
            env = {k: v for k, v in os.environ.items() if not k.startswith("WQ_")}
            if folder is not None:
                env["WQ_SEALED_REFS"] = folder
            if judged is not None:
                env[JUDGED] = judged
            return subprocess.run([sys.executable, "-IB", script, "--planted", "judge" if asked else "scan", rng, *asked, where], capture_output=True, text=True, errors="replace",
                                  env=env, cwd=t, timeout=300)

        dirty = run("clean..HEAD", repo)
        checks.append(("over planted places it ends with 1", dirty.returncode == 1))
        for says in ("docs/note.md:2", "docs/new.md:1", "packed.zip!inside.txt:1", "the file name ***/***.txt", "the file name ***/***.md", "message:3", "docs/run.md:1"):
            checks.append((f"it finds the planted place {says}", says in dirty.stdout))
        checks.append(("it prints no planted word", not any(w in dirty.stdout + dirty.stderr for w in (*words, *marks, *pair, *call.replace("/", " ").split()))))
        checks.append(("a range without any is clean", run("start..clean", repo).returncode == 0))
        checks.append(("a bare revision reads the root commit", run("HEAD", snapshot).returncode == 1))
        put(plain, "a.txt", " ".join(words).encode())      # changed in the checkout, and in no commit
        checks.append(("a bare revision is read without the checkout beside it", run("HEAD", plain).returncode == 0))
        for what, folder in (("unset", None), ("missing", os.path.join(t, "missing")), ("empty", os.path.join(t, "empty")),
                             ("inside a git worktree", os.path.join(repo, "inside"))):
            checks.append((f"a set {what} is refused", run("clean..HEAD", repo, folder).returncode == 2))
        book = os.path.join(t, "judged")
        at = {rel: f"{rel}:{n} (commit {commit[:12]})" for rel, n, commit in (("docs/note.md", 2, made_at), ("docs/new.md", 1, made_at), ("docs/run.md", 1, made_at))}
        at.update({name: f"the file name {name} (commit {made_at[:12]})" for name in (f"{marks[0]}/{marks[1]}.txt", f"{pair[0]}/{pair[1]}.md")})
        for what, rel, who, why in (("a line that repeats a run of words is never judged", "docs/note.md", "a reader", "the range holds no such line"),
                                    ("a line that says something new is never judged", "docs/new.md", "a reader", "it says something new"),
                                    ("a name that says something new is never judged", f"{marks[0]}/{marks[1]}.txt", "a reader", "it says something new"),
                                    ("the maker of a commit judges none of its places", "docs/run.md", "planted", "the author or committer of a commit")):
            no = run("clean..HEAD", repo, refs, book, at[rel], who)
            checks.append((what, no.returncode == 2 and why in no.stdout))
        checks.append(("a place of marked tokens is judged", run("clean..HEAD", repo, refs, book, at["docs/run.md"], "a reader").returncode == 0))
        less = run("clean..HEAD", repo, refs, book)
        checks.append(("a judged place alone is left out, and counted", less.returncode == 1 and "docs/run.md" not in less.stdout and
                       "docs/note.md:2" in less.stdout and "message:3" in less.stdout and "1 judged place(s) left out" in less.stdout))
        checks.append(("a file name of marked tokens is judged", run("clean..HEAD", repo, refs, book, at[f"{pair[0]}/{pair[1]}.md"], "a reader").returncode == 0))
        less = run("clean..HEAD", repo, refs, book)
        checks.append(("a judged name alone is left out, and counted", less.returncode == 1 and "the file name ***/***.md" not in less.stdout and
                       "the file name ***/***.txt" in less.stdout and "2 judged place(s) left out" in less.stdout))
        witness = ("--said-by", f"{said_at}:said.txt")
        no = run("clean..HEAD", repo, refs, book, at["docs/new.md"], "a reader", *witness)
        checks.append(("a witness no branch of origin holds is refused", no.returncode == 2 and "the witness does not hold" in no.stdout))
        git(repo, "update-ref", "refs/remotes/origin/elsewhere", said_at)
        checks.append(("a line a published witness says is judged", run("clean..HEAD", repo, refs, book, at["docs/new.md"], "a reader", *witness).returncode == 0))
        less = run("clean..HEAD", repo, refs, book)
        checks.append(("a place its witness says is left out", less.returncode == 1 and "docs/new.md" not in less.stdout and "3 judged place(s) left out" in less.stdout))
        git(repo, "update-ref", "-d", "refs/remotes/origin/elsewhere")
        less = run("clean..HEAD", repo, refs, book)
        checks.append(("a witness published no more is named, and its place is found", less.returncode == 1 and "docs/new.md:1" in less.stdout and
                       "number 3: their witness (said_by) does not hold" in less.stdout))
    wrong = [what for what, ok in checks if not ok]
    print(f"the sealed scan tested itself: {len(checks) - len(wrong)} of {len(checks)} checks hold")
    for what in wrong:
        print(f"   it does not hold: {what}")
    return 1 if wrong else 0


def main(argv):
    os.environ.update(as_made())      # every git of this scan, and of its self-test
    planted = argv[:1] == ["--planted"]      # a word of the call, never of the environment, which a shell hands on to every scan it starts
    argv = argv[planted:]
    if argv[:1] == ["selftest"] and len(argv) == 1:
        r = selftest(os.path.abspath(__file__))
        print("the reference set is never in CI: the pre-push hook on the machine scans with it" if r == 0 else
              "SCAN REFUSED: the sealed scan does not pass its own test on this machine")
        return 2 if r else 0
    said_by = None
    if argv[:1] == ["judge"] and "--said-by" in argv[:-1]:
        i = argv.index("--said-by")
        said_by, argv = argv[i + 1], argv[:i] + argv[i + 2:]
    wants = {"scan": 2, "judge": 4}.get(argv[0] if argv else "", 0)
    if not wants or len(argv) not in (wants, wants + 1) or "--said-by" in argv:
        print(__doc__, file=sys.stderr)
        return 2
    repo = argv[wants] if len(argv) > wants else subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True).stdout.strip()
    if not repo or not os.path.isdir(repo):
        print("SCAN REFUSED: no repository to scan (name it, or run inside a checkout)")
        return 2
    try:
        return scan(argv[1], repo, (*argv[2:4], said_by) if argv[0] == "judge" else None, planted)
    except Refused as why:
        print(f"SCAN REFUSED: {why}")
    except Exception as e:   # a scan that could not run is refused, never clean; its message may name a place, so only its kind
        print(f"SCAN REFUSED: the sealed scan could not run ({type(e).__name__})")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
