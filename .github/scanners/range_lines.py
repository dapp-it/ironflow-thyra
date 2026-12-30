r"""What a range of commits would publish, read once and the same way for every check of secret-scan.sh.

  added(rng)  -> (commit or None, path, line number, text) for every ADDED line: of every commit, and of the range's net diff
                 (None). A push publishes each commit, so a line added by one and removed by the next is not gone. A bare revision has no
                 net diff: every commit it reaches is read from the root on, and git would compare it with the checkout. Of a merge commit
                 it is what the merge itself wrote (`--diff-merges=remerge`: the difference to the merge git would have made alone).
  names(rng)  -> (commit or None, path) for every file the range adds or changes: a picture and an empty file have no added line
                 one could read, so their names are never read off a "+++" line.
  messages(rng) -> (commit, text), and a second time as its bytes stand when the commit names an encoding of its own or holds a NUL byte,
                 where git stops reading; then what else its object says: a signed tag that was merged, a signature, any other header.
  packed(rng) -> (commit, path of the file, name of the part, line number, text) for what lies inside a packed file, and
                 (commit, path, None, 0, why) for a packed file nobody can look into here. A file is packed by its first bytes,
                 whatever it is called; a packed part is opened in turn ("outer!inner" names it), DEEPEST layers down.

 - hunk counts, not a "+++" prefix test: an added line whose text starts with "++" is "+++..." in a diff and was skipped.
 - split on b"\n" only and decode with errors="replace": a NUL byte, a lone CR or a form feed in a diff is just a character.
 - --text and --no-textconv: git shows "Binary files differ" and NO line of a file that has a NUL near its
   start, of a UTF-16 text and of a file an attribute names "-diff". A line with NUL bytes is read
   a second time without them, which is how a UTF-16 text becomes readable.
 - core.quotepath=off, or a name with an umlaut arrives as "\303\274" and matches nothing.
   Git writes a name with a quote, a backslash or a control character in quotes all the same (header_path), and the prefixes a/ and b/
   are asked for: a clone's settings may name others, or none.
 - as_made: git shows here what this machine puts in the place of a commit, a tree or a file (git replace), or of its parents (a graft,
   a shallow file); a push sends each as it was made. A commit-graph file is this machine's own word for the parents too. Every git here,
   and every git of the scans, runs in the environment as_made gives. A clone that is shallow in truth lacks what lies behind the cut,
   so a range that needs it cannot be read, and the check is refused.
 - i18n.logOutputEncoding=UTF-8 (as_made too), or git log writes in the encoding the clone's settings name: a word with an umlaut in a message is
   other bytes then, and in UTF-16 not even the lines between two commits are read.

  python3 -I range_lines.py names <range>      every name once (secret-scan.sh, the suspicious paths)
"""
import bz2
import gzip
import io
import lzma
import os
import re
import struct
import subprocess
import sys
import tarfile
import zipfile
import zlib

# secret-scan.sh and the two hooks say the same. The settings, in git's own writing: no commit-graph, git log in UTF-8, no word of a
# signature check in its lines, and not git's six lines of advice about grafts for each call that is told to read none.
AS_MADE = {"GIT_NO_REPLACE_OBJECTS": "1", "GIT_GRAFT_FILE": os.devnull, "GIT_SHALLOW_FILE": os.devnull}
SETTINGS = "'core.commitgraph'='false' 'i18n.logoutputencoding'='UTF-8' 'log.showsignature'='false' 'advice.graftfiledeprecated'='false'"
GIT = ["git", "-c", "core.quotepath=off"]
COMMON = ["-p", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", "--text", "--src-prefix=a/", "--dst-prefix=b/"]
EACH = ["--diff-merges=remerge", "--root", "--format=@@COMMIT@@ %H"]
HUNK = re.compile(rb"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def as_made(env=None, shallow=False):
    """The environment of a git that reads each object as it was made, as a push sends it. shallow: a clone that is shallow in truth is
    read as far as it goes, for a caller that asks how far that is."""
    env = {**(os.environ if env is None else env), **AS_MADE}
    if shallow:
        del env["GIT_SHALLOW_FILE"]
    said = env.get("GIT_CONFIG_PARAMETERS", "")
    if not said.endswith(SETTINGS):      # the last word counts
        env["GIT_CONFIG_PARAMETERS"] = f"{said} {SETTINGS}".strip()
    return env


def printable(path):
    """A path as one line of a report: a line break in a name would begin a line of its own, which the scan never said."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in path)


def git_lines(argv):
    proc = subprocess.Popen([*GIT, *argv], stdout=subprocess.PIPE, env=as_made())
    yield from proc.stdout   # a binary pipe iterates by b"\n" only
    if proc.wait() != 0:
        raise RuntimeError(f"git {argv[0]} failed")


QUOTED = re.compile(rb'\\([0-7]{3}|.)')
ESCAPED = {b"a": b"\a", b"b": b"\b", b"t": b"\t", b"n": b"\n", b"v": b"\v", b"f": b"\f", b"r": b"\r"}


def header_path(raw):
    """The path a "+++ " line names, "" for /dev/null. Git ends the line of a name with a blank in it with a tab, and writes a name with
    a quote, a backslash or a control character in quotes."""
    raw = raw.removesuffix(b"\t")
    if raw.startswith(b'"'):
        raw = QUOTED.sub(lambda m: bytes([int(m[1], 8)]) if len(m[1]) == 3 else ESCAPED.get(m[1], m[1]), raw[1:-1])
    path = raw.decode("utf-8", "replace")
    return path[2:] if path.startswith("b/") else ""


def added_lines(argv):
    """Yield (commit or None, path, new line number, text) for every added line of `git <argv>`, found by the hunk counts."""
    commit, path, old_left, new_left, lineno = None, "", 0, 0, 0
    for raw in git_lines(argv):
        raw = raw.rstrip(b"\n")
        if old_left > 0 or new_left > 0:
            c = raw[:1]
            if c == b"+":
                new_left -= 1
                lineno += 1
                text = raw[1:].decode("utf-8", "replace")
                yield commit, path, lineno, text
                if "\0" in text:
                    yield commit, path, lineno, text.replace("\0", "")
            elif c == b"-":
                old_left -= 1
            elif c != b"\\":   # "\ No newline at end of file" belongs to no side
                old_left -= 1
                new_left -= 1
                lineno += 1
        elif raw.startswith(b"@@COMMIT@@ "):
            commit = raw[11:].decode("ascii", "replace")
        elif raw.startswith(b"+++ "):
            path = header_path(raw[4:])
        else:
            h = HUNK.match(raw)
            if h:
                old_left = int(h.group(1)) if h.group(1) is not None else 1
                new_left = int(h.group(3)) if h.group(3) is not None else 1
                lineno = int(h.group(2)) - 1


def with_net_diff(rng, log, diff):
    """The git calls that read a range: its commits, and its net diff when it has two ends. `git diff` of one revision compares it with the
    checkout, which is no part of what goes out."""
    return [["log", *log, rng], ["diff", *diff, rng]] if ".." in rng else [["log", *log, rng]]


def added_by_source(rng):
    """The two streams of `added`, apart: every commit's own lines first, then the net diff of the range."""
    for argv in with_net_diff(rng, [*COMMON, *EACH], COMMON):
        yield added_lines(argv)


def added(rng):
    for stream in added_by_source(rng):
        yield from stream


def _records(argv):
    out = subprocess.run([*GIT, *argv], stdout=subprocess.PIPE, check=True, env=as_made()).stdout
    return [r.decode("utf-8", "replace") for r in out.split(b"\0")]


RAW = ["-z", "--raw", "--no-abbrev", "--no-renames", "--diff-filter=d"]


def changed(rng):
    """(commit or None, path, mode, blob) of every file the range adds or changes: of every commit (what a merge wrote included)
    and of the range's net diff (None)."""
    for argv in with_net_diff(rng, [*RAW, *EACH], RAW):
        commit, meta = None, None
        for rec in _records(argv):
            if meta is not None:       # the path follows its ":<old mode> <new mode> <old blob> <new blob> <status>" record
                yield commit, rec, *meta
                meta = None
            elif rec.lstrip("\n").startswith("@@COMMIT@@ "):
                commit = rec.lstrip("\n")[11:]
            elif rec.lstrip("\n").startswith(":"):
                _, mode, _, blob, _ = rec.lstrip("\n").split(" ")
                meta = (mode, blob)


def names(rng):
    for commit, path, _, _ in changed(rng):
        yield commit, path


OF_A_COMMIT = re.compile(rb"(?:tree|parent|author|committer|encoding) ")
NOT_OF_A_TAG = re.compile(rb"(?<=^mergetag )object .*\n type .*(?=\n)|\n tagger .*")      # as the hook leaves them out of a tag it reads


def messages(rng):
    """Each message, turned into UTF-8 from the encoding its commit names. A clone with i18n.commitEncoding set names that encoding whatever
    the message was written in, and the turned text is then the wrong one: so the bytes of such a commit are read as they stand too. The other
    headers go out with the commit as well, and no git log shows them. Who made it is no message."""
    for rec in _records(["log", "-z", "--format=%H%x1f%B", rng]):
        commit, sep, text = rec.partition("\x1f")
        if sep:
            yield commit, text
    for commit, whole in contents(raw.decode().strip() for raw in git_lines(["rev-list", rng, "--"])):
        head, _, body = whole.partition(b"\n\n")
        if b"\nencoding " in head or b"\0" in body:
            yield commit, body.replace(b"\0", b"").decode("utf-8", "replace")
        for header in re.split(rb"\n(?! )", head):      # a header goes on in the lines that begin with a blank
            if not OF_A_COMMIT.match(header):
                yield commit, NOT_OF_A_TAG.sub(b"", header).replace(b"\n ", b"\n").replace(b"\0", b"").decode("utf-8", "replace")


# What a file is, told by its first bytes and never by its name. The kinds this opens with Python's own library come first; every
# other kind here is packed too (or holds its text as drawing orders, a PDF), and nobody can look into it here.
BINARY = rb"(?=.{0,7999}\x00)"      # a NUL in the first 8000 bytes, as git tells a binary file: a mark of plain letters counts only there
LZMA_DICT = b"|".join(re.escape(d.to_bytes(4, "little")) for n in range(12, 32) for d in (1 << n, 3 << (n - 1)))
KINDS = [(re.compile(mark, re.S), name) for mark, name in (
    (rb"PK\x03\x04|PK\x05\x06|PK\x07\x08", "zip"),          # and every kind made of a zip: jar, docx, xlsx, odt, epub, whl, ...
    (rb"\x1f\x8b", "gzip"),
    (rb"BZh[1-9](?:1AY&SY|\x17rE8P\x90)", "bz2"),
    (rb"\xfd7zXZ\x00", "xz"),
    (BINARY + rb".{257}ustar", "tar"),
    (rb"7z\xbc\xaf\x27\x1c", "7z"),
    (rb"\x28\xb5\x2f\xfd|[\x50-\x5f]\x2a\x4d\x18", "zstd"),
    (rb"Rar!\x1a\x07", "rar"),
    (rb"%PDF-", "pdf"),
    (BINARY + rb"PAR1", "parquet"),
    (rb"Obj\x01", "avro"),
    (BINARY + rb"ORC", "orc"),
    (rb"\x04\x22\x4d\x18|\x02\x21\x4c\x18", "lz4"),
    (rb"\x1f\x9d", "compress"),
    (BINARY + rb"LZIP", "lzip"),
    (rb"MSCF\x00{4}", "cab"),
    (rb"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole2"),          # an Office file of the old kind, a mail message
    # xz's older form has no mark: its header is told as liblzma tells it (a dictionary of 2^n or 3 * 2^(n-1) bytes, a size
    # unknown or below 256 GiB)
    (rb"[\x00-\xe0](?:" + LZMA_DICT + rb")(?:\xff{8}|.{4}[\x00-\x3f]\x00{3})", "lzma"),
)]
STREAM = {"gzip": gzip.open, "bz2": bz2.open, "xz": lzma.open, "lzma": lzma.open}
OPENS = {"zip", "tar", *STREAM}
MOST = 200_000_000      # bytes unpacked of one file, all its layers together: a packed file can be small and endless
DEEPEST = 4             # layers opened one inside the other; a packed file deeper inside is not looked into
DOES_NOT_OPEN = (zipfile.BadZipFile, tarfile.TarError, OSError, EOFError, ValueError, RuntimeError, NotImplementedError, struct.error,
                 lzma.LZMAError, zlib.error)


def kind(data):
    """The kind of a file by its first bytes (KINDS), "zip" too for a zip behind other bytes (a jar after its start script), None
    for every other file: what it says stands in its lines."""
    for mark, name in KINDS:
        if mark.match(data):
            return name
    return "zip" if zipfile.is_zipfile(io.BytesIO(data)) else None


class TooLarge(ValueError):
    pass


def take(left, n):
    if n > left[0]:
        raise TooLarge("it unpacks to more than this check reads")
    left[0] -= n


def opened(data, k, left):
    """(name, bytes) of each part one layer of kind k holds, in memory; what it unpacks is taken from `left`. Raises when it
    cannot be opened."""
    if k == "zip":
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            files = [i for i in z.infolist() if not i.is_dir()]
            take(left, sum(i.file_size for i in files))
            for i in files:
                yield i.filename, z.read(i)      # a part under a password raises
    elif k == "tar":
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as t:
            for m in t:
                if m.isfile():
                    take(left, m.size)
                    yield m.name, t.extractfile(m).read()
    else:
        with STREAM[k](io.BytesIO(data)) as f:
            body = f.read(left[0] + 1)
        take(left, len(body))
        yield "", body


def parts(data, k, at="", depth=1, left=None):
    """(name, bytes, None) of every part a packed file of kind k holds, to be read as text, and of the parts of each packed part,
    DEEPEST layers down; (name, None, why) of what nobody can look into here. A tar holds its files as they are, and is read as
    text like any file: only the packed files in it are opened."""
    left = [MOST] if left is None else left
    try:
        for name, body in opened(data, k, left):
            name = f"{at}!{name}" if at and not at.endswith("!") else at + name     # "a.zip!b.gz!" is what b.gz unpacks to
            if k != "tar":
                yield name, body, None
            inner = kind(body)
            if inner is None:
                continue
            if inner not in OPENS:
                yield name, None, f"no reader for this kind: {inner}{where(name)}"
            elif depth == DEEPEST:
                yield name, None, f"packed {DEEPEST + 1} layers deep, deeper than this opens{where(name)}"
            else:
                yield from parts(body, inner, name, depth + 1, left)
    except TooLarge as e:
        yield at, None, f"{e}{where(at) if at else ''}"
    except DOES_NOT_OPEN as e:
        yield at, None, f"it does not open: {type(e).__name__}{where(at) if at else ''}"


def where(name):
    return f", at {name} inside it" if name else ", inside it"


def contents(blobs):
    """(blob, its bytes) of every blob, or other object, named, from one git cat-file."""
    proc = subprocess.Popen(["git", "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=as_made())
    for blob in blobs:
        proc.stdin.write(f"{blob}\n".encode())
        proc.stdin.flush()
        said = proc.stdout.readline().split()      # "<blob> <type> <size>", or "<blob> missing"
        if len(said) != 3:
            raise RuntimeError(f"git has no object {blob} in this clone, so the range cannot be read whole")
        size = int(said[2])
        yield blob, proc.stdout.read(size)
        proc.stdout.read(1)
    proc.stdin.close()
    if proc.wait() != 0:
        raise RuntimeError("git cat-file failed")


def packed(rng):
    """Every file the range adds or changes is judged by its first bytes, whatever it is called (kind): a packed one is opened, the
    parts that are packed in turn; a kind nobody can open here is named."""
    places = {}      # blob -> its places (commit, path): each blob is read once, each place named once
    for commit, path, mode, blob in changed(rng):
        if mode != "160000" and all(p != path for _, p in places.setdefault(blob, [])):      # 160000: a submodule, no file here
            places[blob].append((commit, path))
    for blob, data in contents(places):
        k = kind(data)
        if k is None:
            continue
        for commit, path in places[blob]:
            if k not in OPENS:
                yield commit, path, None, 0, f"no reader for this kind: {k}"
                continue
            for name, body, why in parts(data, k):
                if why is not None:
                    yield commit, path, None, 0, why
                    continue
                yield commit, path, name, 0, name      # its name goes out too
                for n, raw in enumerate(body.split(b"\n"), 1):
                    text = raw.decode("utf-8", "replace")
                    yield commit, path, name, n, text.replace("\0", "") if "\0" in text else text


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "names":
        raise SystemExit("usage: range_lines.py names <range>")
    for one in sorted({path for _, path in names(sys.argv[2])}):
        print(printable(one))
