r"""The local secret values: every value a file of their folder holds, compared with everything a push publishes.

    SECRETS_DIR=<folder> RANGE=<range> python3 -I local_values.py      (secret-scan.sh calls it; exit 0, 1 or 2 as there)

Every file of the folder is read, whatever its size, its name or its encoding, a linked folder and the parts of a packed file included.

 - The lines of a file, NAME=value or bare: every value of 12 and more characters without a blank, but no URL and no path. This rule is the
   oldest, and it holds for every text.
 - Private keys in PEM: every line of the body, broken by line ends or by the "\n" of a string, whatever head lines stand before it. Of
   any other PEM block (a certificate) the first line. What stands beside a block in the file is read like any text.
 - JSON, YAML, XML, INI, .properties, .netrc and .pgpass: each value with the key it stands under (judge says which are compared), JSON
   inside a string and text inside base64 too.
 - A URL: the password in it, and each part of it that is no plain word.
 - Any other text: every piece of 16 and more characters that is no plain word.
 - A file that is no text (a keystore): the file as a whole, as bytes and in base64. What it holds inside is not read, and the report says so.

What it leaves out it says: by key and file when the key names a secret, else as a count. What it cannot read (a file nobody can look into
here, an encrypted one, a link to nothing) it names, and the check is refused: a value nobody compared is not one that was not found.
No output holds a value or a piece of one: the report names the file and the key."""
import base64
import binascii
import codecs
import html
import json
import os
import re
import stat
import sys
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.dont_write_bytecode = True      # a scan leaves the checkout as it found it
from range_lines import DEEPEST, DOES_NOT_OPEN, MOST, OPENS, added, kind, messages, names, opened, packed, printable

# ---- what a value looks like ---------------------------------------------------------------------------------------------------------------

UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.I)
CAMEL = re.compile(r"[a-z]*(?:[A-Z]{1,5}[a-z]{2,})*[A-Z]{0,5}|[A-Z]+")
WORD_WITH_NUMBER = re.compile(r"[A-Za-z]{2,}\d{1,4}|\d{1,4}[A-Za-z]{2,}|[a-z]{1,8}\d{1,4}[a-z]{1,8}|[A-Z]{1,8}\d{1,4}[A-Z]{1,8}")
TEMPLATE = re.compile(r"\$\{[^{}]*\}|\$\w+|\$\(.*\)|\{\{.*\}\}|<[^<>]+>|%\w+%|%\(\w+\)s|\*\w+")
CODE = re.compile(r"[\s*{}()<>|\\\"'`]")      # under a key that names no secret: a sentence, a pattern, a template, a line of code (its pieces are compared)
DIGEST = re.compile(r"\bsha(?:1|256|384|512)[:-][A-Za-z0-9+/=]{32,}")
PUBLIC_KEY = re.compile(r"\b(?:ssh-[\w@.-]+|ecdsa-[\w@.-]+|sk-[\w@.-]+)\s+AAAA[A-Za-z0-9+/=]+")
PIECE = re.compile(r"[A-Za-z0-9+/_=~.-]{16,}")


def ordinary(text):
    """Words, numbers, names made of both, a path or a version of them, a UUID: what a setting holds. Anything drawn at random is not."""
    if UUID.fullmatch(text):
        return True
    if re.search(r"[^\w\s.:/@+,()=-]", text):
        return False
    short = 0
    for piece in re.findall(r"[^\W_]+", text):
        plain = "".join(c if c.isascii() else "a" for c in piece)
        if plain.isdigit():
            if len(plain) > 10:
                return False
        elif plain.isalpha():
            if not CAMEL.fullmatch(plain):
                return False
        elif not (WORD_WITH_NUMBER.fullmatch(plain) and len(plain) <= 16):
            short += 1
            if len(plain) > 5 or short > 2:
                return False
    return True


def is_path(text):
    return bool(re.match(r"/|\.{1,2}/|~/|file:|classpath:|[A-Za-z]:\\", text)) and ordinary(text.replace("\\", "/").replace("~", ""))


# ---- what a key says ---------------------------------------------------------------------------------------------------------------------

SECRET = re.compile(r"token|secret|passw|passphrase|passcode|kennwort|credential|api_?key|private_?key|access_?key")
SECRET_WORDS = {"pwd", "pw", "pass", "psk", "mnemonic"}
MAY_BE_SECRET = {"key", "keys", "auth", "authorization", "bearer", "salt", "pepper", "seed", "pin", "session", "cookie", "otp", "totp", "webhook", "dsn", "signing"}
# A key that ends with one of these says something ABOUT a secret, or says who and where.
ABOUT = {"file", "path", "url", "uri", "type", "name", "names", "prefix", "env", "var", "dir", "mount", "source", "ttl", "expiry", "expires", "expiration",
         "policy", "endpoint", "provider", "claim", "header", "field", "count", "length", "size", "param", "issuer", "audience", "scope", "scopes", "mode",
         "enabled", "kind", "label", "version", "format", "template", "service", "manager", "store", "location", "mapping", "hint", "description", "comment",
         "user", "username", "login", "host", "port", "email", "realm", "lifespan", "algorithm", "alg", "use"}
USER_KEY = re.compile(r"(^|_)(USER|USERNAME)$")
PUBLIC_MEMBERS = {"kty", "crv", "x", "y", "n", "e", "kid", "alg", "use", "key_ops", "x5c", "x5t", "x5t#S256", "x5u"}      # of a JWK (RFC 7517, 7518)


def snake(key):
    return re.sub(r"[\s.-]+", "_", re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", key)).lower().strip("_")


def shown(path):
    """The key a value stands under, for the report. A key can hold a value itself: one that is no plain name is not printed."""
    return ".".join(k if re.fullmatch(r"[\w.$@/\[\] '-]{1,60}", k) and ordinary(re.sub(r"[$'\[\]]", " ", k)) else "(a key)" for k in path)


def says_secret(path):
    """2: the key itself names a secret. 1: it may, or a key above it does. 0: neither."""
    if not path:
        return 0
    last = snake(path[-1])
    words = last.split("_")
    if "public" in words or words[-1] in ABOUT:
        return 0
    if SECRET.search(last) or SECRET_WORDS & set(words):
        return 2
    return 1 if MAY_BE_SECRET & set(words) or any(SECRET.search(snake(k)) for k in path[:-1]) else 0


# ---- the values of the folder ------------------------------------------------------------------------------------------------------------

class Folder:
    def __init__(self):
        self.held = {}         # value -> {(file, the place in it, held as an account name, its key names a secret)}
        self.left = set()      # (file, key, why) of what is not compared though its key names a secret
        self.plain = set()     # (file, key) of what is not compared, a plain word under a key that names no secret
        self.whole = []        # files compared as a whole
        self.unread = []       # (file, why)

    def add(self, value, file, place, user=False, secret=False):
        self.held.setdefault(value, set()).add((file, place, user, secret))


def lines_of(folder, file, text):
    """The oldest rule, over every text: NAME=value or a bare line, 12 characters and more, no blank in it, no URL and no path."""
    for n, line in enumerate(text.splitlines(), 1):
        v = (line.split("=", 1)[1] if "=" in line else line).strip().strip('",').strip("'")
        if len(v) >= 12 and not v.startswith(("http://", "https://", "/")) and " " not in v:
            key = line.split("=", 1)[0].strip().removeprefix("export ").strip() if "=" in line else None
            known = key is not None and shown((key,)) == key
            folder.add(v, file, key if known else f"line {n}", user=bool(key is not None and USER_KEY.search(key)))


def judge(folder, file, path, value, place=None, user=None):
    """One value under its key. Under a key that names a secret everything of 12 and more characters is compared, and from 8 on what is no
    plain word; under a key that may name one, or below one that does, what is no plain word from 8 on; else what is none from 12 on."""
    v = value.strip()
    place = place or shown(path)
    if not v:
        return
    user = bool(USER_KEY.search(snake(path[-1]).upper())) if user is None and path else bool(user)
    says = says_secret(path)
    if TEMPLATE.fullmatch(v) or v.startswith("ENC["):
        why = "it stands for a value kept elsewhere"
    elif says and is_path(v):
        why = "the path of a file"
    elif len(v) >= 12 and says == 2:
        why = None
    elif len(v) >= (8 if says else 12) and not ordinary(v) and (says or not CODE.search(v)) and not DIGEST.fullmatch(v) and "://" not in v:
        why = None
    else:
        why = "shorter than 8 characters" if len(v) < 8 else "a plain word"
    if why is None:
        folder.add(v, file, place, user, says == 2)
    elif says == 2:
        folder.left.add((file, place, why))
    else:
        folder.plain.add((file, place))
    pieces(folder, file, v, place, user)
    for m in re.finditer(r"\b[a-z][a-z0-9+.-]{0,30}://[^\s/:@\"']*:([^\s/\"']+)@", v, re.I):
        for password in {m.group(1), urllib.parse.unquote(m.group(1))}:
            judge_as(folder, file, password, f"{place}, the password in its URL")
    for m in re.finditer(r"[?&;,\s]([\w.-]{1,64})=([^&;\s\"'#]+)", v):
        judge(folder, file, (*path, m.group(1)), urllib.parse.unquote(m.group(2)), f"{place}, {shown((m.group(1),))} in it")
    if "://" in v:
        for part in re.split(r"[/?&=#:@\s]+", v.split("://", 1)[1]):
            if len(part) >= 16 and not ordinary(part):
                folder.add(part, file, f"{place}, a part of its URL")
    inner = out_of_base64(v)
    if inner:
        judge(folder, file, path, inner, f"{place}, out of its base64", user)


def judge_as(folder, file, password, place):
    if len(password) >= 12 or (len(password) >= 8 and not ordinary(password)):
        folder.add(password, file, place, secret=True)
    elif not TEMPLATE.fullmatch(password):
        folder.left.add((file, place, "short or a plain word"))


def out_of_base64(v):
    """The text a base64 value holds, None when it holds none: random bytes are no text."""
    if len(v) < 12 or not re.fullmatch(r"[A-Za-z0-9+/_-]+={0,2}", v):
        return None
    try:
        text = base64.b64decode(v.rstrip("=").replace("-", "+").replace("_", "/") + "=" * (-len(v.rstrip("=")) % 4), validate=True).decode("ascii")
    except (binascii.Error, ValueError):
        return None
    return text if text.strip().isprintable() and len(text) >= 8 else None


def pieces(folder, file, text, place, user=False):
    """Every piece of 16 and more characters that is no plain word. A digest and a public SSH key are said to the world."""
    for m in PIECE.finditer(PUBLIC_KEY.sub(" ", DIGEST.sub(" ", text))):
        piece = m.group().strip("./-_~") if ordinary(m.group()[:1] + "x") else m.group()
        for one in {m.group(), piece, *(p for p in m.group().split("/") if len(p) >= 20 and len(m.group()) <= 400)}:
            if len(one) >= 16 and not ordinary(one) and not out_of_base64(one):
                folder.add(one, file, place, user)


BEGIN = re.compile(r"-----BEGIN ([^-\n]{1,60})-----")
END = re.compile(r"-----END [^-\n]{1,60}-----")
BODY = re.compile(r"[A-Za-z0-9+/=]+")
HEAD = re.compile(r"[A-Za-z][A-Za-z-]*: .*|=[A-Za-z0-9+/]{4}")
BREAK = re.compile(r"(?:\\+[nr])+")


def pem_out(folder, file, text):
    """The PEM blocks of a text, each compared; the text without them, line for line, so that what stands beside them is read too."""
    out, at = [], 0
    begins, ends = list(BEGIN.finditer(text)), END.finditer(text)
    end = next(ends, None)
    for begin, following in zip(begins, [*begins[1:], None]):
        while end and end.start() < begin.end():
            end = next(ends, None)
        closed = end and (not following or end.start() < following.start())
        stop = end.start() if closed else following.start() if following else len(text)
        body, rest = [], []
        for line in text[begin.end():stop].split("\n"):
            kept = [p for p in BREAK.split(line) if not take_body(p, body)]
            rest.append(" ".join(kept))
        out += [text[at:begin.start()], "\n".join(rest)]
        at = end.end() if closed else stop
        compare = body if "PRIVATE KEY" in begin.group(1) else body[:1]
        least = 32 if any(len(b) >= 32 for b in compare) else 16
        what = "a private key" if "PRIVATE KEY" in begin.group(1) else "a PEM block"
        for b in compare:
            if len(b) >= least:
                folder.add(b, file, what, secret=True)
            if len(b) > 76:      # one long line here can be broken there: its first line, and the third of either width in use
                for piece in {b[:64], b[128:192], b[152:228]}:
                    if len(piece) >= 32:
                        folder.add(piece, file, what, secret=True)
    out.append(text[at:])
    return "".join(out)


def take_body(piece, body):
    """Whether a piece of a block belongs to it: a line of its body (kept in `body`), a head line, nothing but blanks and quotes."""
    bare = piece.strip().strip("\"',").strip()
    if BODY.fullmatch(bare) and (len(bare) >= 16 or body):
        body.append(bare)
        return True
    return not bare or bool(HEAD.fullmatch(bare))


def as_json(text):
    """What a text holds as JSON, or as one JSON value a line; None when it is neither."""
    if text.lstrip()[:1] not in ("{", "["):
        return None
    try:
        return [json.loads(text)]
    except (ValueError, RecursionError):
        pass
    try:
        return [json.loads(line) for line in text.split("\n") if line.strip()]
    except (ValueError, RecursionError):
        return None


def walk(folder, file, node, path):
    if isinstance(node, dict):
        name = next((node[k] for k in ("name", "key") if isinstance(node.get(k), str)), None)
        for k, v in node.items():
            pieces(folder, file, k, f"{shown(path) or 'the top'}, the name of a key")
            if isinstance(node.get("kty"), str):
                if k not in PUBLIC_MEMBERS and isinstance(v, str) and len(v) >= 16:
                    folder.add(v, file, shown((*path, k)), secret=True)
                continue
            walk(folder, file, v, (*path, name if k == "value" and name else k))
    elif isinstance(node, list):
        for v in node:
            walk(folder, file, v, path)
    elif isinstance(node, str):
        within = as_json(node)
        if within is not None:
            for one in within:
                walk(folder, file, one, path)
        elif "\n" in node.strip() or "-----BEGIN" in node:
            read_text(folder, file, node, path)
        else:
            judge(folder, file, path, node)
    elif isinstance(node, (int, float)) and not isinstance(node, bool) and says_secret(path):
        judge(folder, file, path, str(node))


QUOTED = re.compile(r"\"((?:[^\"\\]|\\.)*)\"|'((?:[^']|'')*)'")
ASSIGNED = re.compile(r"(?:export\s+|set\s+|-\s+|\$env:)?([\w\[][\w.\[\]-]{0,120})\s*=(?!=)\s*(.*)", re.S)
KEYED = re.compile(r"((?:-\s+)*)(?:\"((?:[^\"\\]|\\.)+)\"|'([^']+)'|([^\s\"'#{}\[\],&*!|>%@`-][^:#]{0,120}?))\s*:(?:\s+(.*)|$)")
TIGHT = re.compile(r"([\w.@-]{1,64}):(?!//)(\S+)")
FLOW_KEY_END = re.compile(r":(?=[\s,{}\[\]\"']|$)")
ELEMENT = re.compile(r"<([\w:.-]+)(\s[^<>]*)?>([^<>]+)</\1\s*>")
NAMED = re.compile(r"<[\w:.-]+\s[^<>]*?\b(?:key|name)\s*=\s*[\"']([^\"']+)[\"'][^<>]*?(?:\bvalue\s*=\s*[\"']([^\"']*)[\"'][^<>]*>|>([^<>]+)<)")
ATTRIBUTE = re.compile(r"([\w:.-]+)\s*=\s*\"([^\"<>]*)\"")


ESCAPE = re.compile(r"\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|.)", re.S)
ESCAPED = {"n": "\n", "r": "\r", "t": "\t", "0": "\0", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "e": "\x1b", "\n": ""}


def in_quotes(m):
    """What a quoted text means: '' is a quote in single quotes, a backslash begins an escape in double ones."""
    if m.group(1) is None:
        return m.group(2).replace("''", "'")
    said = lambda e: chr(int(e[1:], 16)) if len(e) > 1 and int(e[1:], 16) < 0x110000 else ESCAPED.get(e, e)
    return ESCAPE.sub(lambda e: said(e.group(1)), m.group(1)).encode("utf-16", "surrogatepass").decode("utf-16", "replace")


def unquoted(raw):
    """What a setting's raw text can mean: the text in its quotes, else the text before a comment, and the whole."""
    raw = raw.strip()
    m = QUOTED.match(raw)
    if m:
        return {m.group()[1:-1], in_quotes(m)}
    return {re.split(r"\s+#", raw, maxsplit=1)[0].rstrip(",;").strip(), raw.strip("\"'").strip()}


def read_text(folder, file, text, above=()):
    """A text of any kind. `above` is the key it stands under, when it is the value of one."""
    text = pem_out(folder, file, text.replace("\r\n", "\n").replace("\r", "\n"))
    lines_of(folder, file, text)
    data = as_json(text)
    if data is not None:
        for one in data:
            walk(folder, file, one, above)
        return
    name = file.rsplit("!", 1)[-1].rsplit("/", 1)[-1]
    lines = text.split("\n")
    full = [line.strip() for line in lines if line.strip()]
    if len(full) == 1 and not above:
        judge(folder, file, (name.split(".")[0] or name,), full[0], "the file's one line")
    if "</" in text or "/>" in text:
        for m in ELEMENT.finditer(text):
            judge(folder, file, (m.group(1),), html.unescape(m.group(3)))
        for m in NAMED.finditer(text):
            judge(folder, file, (m.group(1),), html.unescape(m.group(2) or m.group(3) or ""))
        for m in ATTRIBUTE.finditer(text):
            judge(folder, file, (m.group(1),), html.unescape(m.group(2)))
    if name in (".netrc", "_netrc"):
        for m in re.finditer(r"\b(login|password|account)\s+(\S+)", text):
            judge(folder, file, (m.group(1),), m.group(2))
    stack, section, pair = [], (), {}      # the YAML keys above a line with their indents; the INI section; the name beside a value, by indent
    for n, line in enumerate(lines, 1):
        said = line.strip()
        if not said:
            continue
        note = re.match(r"(?:#|//|;|--)+\s*", said)      # a comment holds values too, and is no level of the text
        if note:
            said = said[note.end():]
        head = re.fullmatch(r"\[{1,2}\s*([\w.:/@ \"'-]+?)\s*\]{1,2}", said)
        if head and not note:
            pieces(folder, file, said, f"line {n}")
            section = (head.group(1).strip().strip('"'),)
            continue
        indent = len(line) - len(line.lstrip())
        m = ASSIGNED.fullmatch(said)
        if m and m.group(2):
            key = m.group(1)
            pieces(folder, file, key, f"line {n}")
            for v in unquoted(m.group(2)):
                judge(folder, file, (*above, *section, key), v, user=bool(USER_KEY.search(key)))
            continue
        m = KEYED.fullmatch(said)
        if m:
            key = next(g for g in m.groups()[1:4] if g is not None).strip()
            indent += len(m.group(1))
            pieces(folder, file, key, f"line {n}")
            if not note:
                if m.group(1):
                    pair = {i: v for i, v in pair.items() if i < indent}
                while stack and stack[-1][0] >= indent:
                    stack.pop()
            over = (*above, *section, *(k for _, k in stack if not note))
            raw = re.sub(r"^(?:[&!]\S*\s+)+", "", m.group(5) or "")
            if key in ("name", "key") and raw:
                pair[indent] = min(unquoted(raw), key=len)
            elif key == "value" and indent in pair:
                key = pair[indent]
            if not note:
                stack.append((indent, key))
            if raw[:1] in ("{", "["):
                walk(folder, file, flow(following(lines, n, raw))[0], (*over, key))
            elif raw and not re.fullmatch(r"[|>][+-]?\d?(?:\s+#.*)?", raw):
                for v in unquoted(raw):
                    judge(folder, file, (*over, key), v)
            continue
        over = (*above, *(k for i, k in stack if i < indent or not indent and i == 0 and said.startswith("- ")))
        bare = re.sub(r"^(?:-\s+)+", "", said)
        if bare[:1] in ("{", "["):
            walk(folder, file, flow(following(lines, n, bare))[0], over)
        if over:
            for v in unquoted(bare):
                judge(folder, file, over, v)
        m = TIGHT.fullmatch(bare)
        if m:
            judge(folder, file, (m.group(1),), m.group(2))
        if name.endswith("pgpass") and bare.count(":") >= 4:
            judge(folder, file, ("password",), re.split(r"(?<!\\):", bare, maxsplit=4)[-1].replace("\\", ""))
        if name.endswith(".properties"):
            m = re.fullmatch(r"([^\s:=]+)[\s:]+(\S.*)", bare)
            if m:
                judge(folder, file, (m.group(1),), m.group(2))
        pieces(folder, file, said, f"line {n}")
        for m in QUOTED.finditer(bare):
            judge(folder, file, over, in_quotes(m), None if over else f"line {n}")
        if "://" in said:
            for one in re.findall(r"\b[a-z][a-z0-9+.-]{0,30}://\S+", said, re.I):
                judge(folder, file, over, one.rstrip("\"',;)>"), f"line {n}")


def following(lines, n, first):
    """The text of a flow that begins on line n with `first`: that line, and the next ones until its brackets are closed."""
    out, open_ = [first], 0
    for line in (first, *lines[n:n + 2000]):
        bare = QUOTED.sub("", line)
        open_ += sum(bare.count(c) for c in "{[") - sum(bare.count(c) for c in "}]")
        if line is not first:
            out.append(line)
        if open_ <= 0:
            break
    return "\n".join(out)


def flow(text, i=0, depth=0):
    """(what the flow of YAML, or loose JSON, at text[i] holds, the index after it), as json.loads would give it: {..}, [..], a quoted or a
    plain text. It takes every form it can and leaves none out: what it does not understand stays a plain text."""
    def blank(i):
        while i < len(text) and (text[i].isspace() or text[i] == "#" and text[i - 1:i].isspace()):
            i = text.find("\n", i) if text[i] == "#" else i + 1
            if i < 0:
                return len(text)
        return i

    def scalar(i):
        m = QUOTED.match(text, i)
        if m:
            return in_quotes(m), m.end()
        at = i
        while i < len(text) and text[i] not in ",{}[]" and not FLOW_KEY_END.match(text, i):
            i += 1
        return text[at:i].strip(), i

    if depth > 60:
        return text[i:], len(text)
    i = blank(i)
    if text[i:i + 1] not in ("{", "["):
        return scalar(i)
    close, pairs, members = "}" if text[i] == "{" else "]", {}, []
    i = blank(i + 1)
    while i < len(text) and text[i] not in "}]":
        before = i
        key, i = flow(text, i, depth + 1)
        i = blank(i)
        if text[i:i + 1] == ":" and isinstance(key, str):
            value, i = flow(text, blank(i + 1), depth + 1)
            if key in pairs or close == "]":
                members.append({key: value})
            else:
                pairs[key] = value
        elif key != "":
            members.append(key)
        i = blank(i)
        if text[i:i + 1] == ",":
            i = blank(i + 1)
        elif i == before:
            i += 1
    out = [pairs, *members] if pairs and members else pairs or members
    return out, i + 1


# ---- the files ---------------------------------------------------------------------------------------------------------------------------

SEALED = ((re.compile(rb"\x03\xd9\xa2\x9a"), "a password store"), (re.compile(rb"age-encryption\.org/v\d"), "encrypted (age)"),
          (re.compile(rb"\s*\$ANSIBLE_VAULT;"), "encrypted (Ansible Vault)"), (re.compile(rb"Salted__|U2FsdGVkX1"), "encrypted (openssl enc)"),
          (re.compile(rb"(?s:.*)-----BEGIN (?:PGP MESSAGE|AGE ENCRYPTED FILE)-----"), "encrypted"))
CONTROL = re.compile(rb"[\x00-\x08\x0e-\x1a\x1c-\x1f]")
MARKS = ((codecs.BOM_UTF8, "utf-8-sig"), (codecs.BOM_UTF32_LE, "utf-32"), (codecs.BOM_UTF32_BE, "utf-32"), (codecs.BOM_UTF16_LE, "utf-16"), (codecs.BOM_UTF16_BE, "utf-16"))


def readings(data):
    """The text of a file, in each encoding it can be meant in; none when it is no text."""
    for mark, codec in MARKS:
        if data.startswith(mark):
            try:
                return [data.decode(codec)]
            except UnicodeError:
                return []
    if b"\0" in data:
        half = len(data) // 2
        for codec, zeros, others in (("utf-16-le", data[1::2].count(0), data[::2].count(0)), ("utf-16-be", data[::2].count(0), data[1::2].count(0))):
            if len(data) % 2 == 0 and zeros > half * 0.6 and others < half * 0.05:
                try:
                    return [data.decode(codec)]
                except UnicodeError:
                    pass
        return []
    try:
        return [data.decode("utf-8")]
    except UnicodeError:
        pass
    if CONTROL.search(data):
        return []
    try:
        old = data.decode("cp1252")
    except UnicodeError:
        old = data.decode("latin-1")
    # as another file would write it, as the range's reader shows these very bytes, and without what is no UTF-8
    return [old, data.decode("utf-8", "replace"), data.decode("utf-8", "ignore")]


def telling_line(text, width, least):
    """A whole line of a text broken at `width` that tells this file from another, from its middle outwards; None when no line does: a run
    of zeros is in many files."""
    lines = [text[i:i + width] for i in range(0, len(text), width)]
    middle = len(lines) // 2
    for i in sorted(range(len(lines)), key=lambda i: abs(i - middle)):
        if len(lines[i]) >= min(least, 16) and len(set(lines[i])) >= min(least, 8 if len(text) <= width else least):
            return lines[i]
    return None


def as_a_whole(folder, file, data):
    """A file that is no text: its most telling line as the range's reader shows it, and a line of its base64 (and hex, of a small one) in the
    widths in use. A text inside it is read as text."""
    what, compared = "the file as a whole", set()
    tells = lambda line: len({c for c in line if c.isprintable() and c != "\ufffd" and not c.isspace()})
    line = max((line.decode("utf-8", "replace") for line in data.split(b"\n")), key=tells)
    if tells(line) >= 8:
        compared |= {line, line.replace("\0", "")}
    for text, width in [(base64.b64encode(data).decode().rstrip("="), w) for w in (64, 76)] + [(data.hex(), 60)] * (len(data) <= 512):
        line = telling_line(text, width, 20 if width != 60 else 10)
        if line:
            compared |= {line, line.replace("+", "-").replace("/", "_")}
    for one in compared:
        folder.add(one, file, what, secret=True)
    if not compared:
        folder.unread.append((file, "no text, and too small or too plain to compare as a whole"))
        return
    folder.whole.append(file)
    lines = [line.decode("utf-8", "ignore") for line in data.split(b"\n")]
    lines_of(folder, file, "\n".join(line for line in lines if tells(line) >= 8))
    for run in re.findall(rb"[\x20-\x7e]{12,}", data):
        pieces(folder, file, run.decode("ascii"), "a text inside it")


def look_into(folder, file, data, depth=1, left=None):
    left = [MOST] if left is None else left
    k = kind(data)
    if k in OPENS:
        if depth > DEEPEST:
            folder.unread.append((file, f"packed more than {DEEPEST} layers deep"))
            return
        try:
            for part, body in opened(data, k, left):
                look_into(folder, f"{file}!{part}" if part else file, body, depth + 1, left)
        except DOES_NOT_OPEN as e:
            folder.unread.append((file, f"it does not open: {type(e).__name__}"))
        return
    if k is not None:
        folder.unread.append((file, f"no reader for this kind: {k}"))
        return
    for mark, why in SEALED:
        if mark.match(data):
            folder.unread.append((file, why))
            return
    texts = readings(data)
    if not texts and re.search(r"\.(gpg|pgp|age|enc)$", file, re.I):
        folder.unread.append((file, "encrypted"))
    elif not texts and data:
        as_a_whole(folder, file, data)
    for text in texts:
        read_text(folder, file, text)


def read_folder(root):
    """Every value the folder holds, and every file of it that cannot be read."""
    folder, seen = Folder(), {os.path.realpath(root)}
    relative = lambda path: os.path.relpath(path, root)
    for at, dirs, files in os.walk(root, followlinks=True, onerror=lambda e: folder.unread.append((relative(e.filename), "the folder cannot be read"))):
        for name in sorted(dirs):
            real = os.path.realpath(os.path.join(at, name))
            if real in seen:      # a link back: its files are read already
                dirs.remove(name)
            seen.add(real)
        for name in sorted(files):
            path = os.path.join(at, name)
            try:
                said = os.stat(path)
                if not stat.S_ISREG(said.st_mode):
                    folder.unread.append((relative(path), "no regular file"))
                elif said.st_size > MOST:
                    folder.unread.append((relative(path), f"larger than the {MOST} bytes this reads"))
                else:
                    with open(path, "rb") as f:
                        look_into(folder, relative(path), f.read())
            except OSError as e:
                folder.unread.append((relative(path), "a link to nothing" if os.path.islink(path) and not os.path.exists(path) else type(e).__name__))
    return folder


# ---- the comparison ----------------------------------------------------------------------------------------------------------------------

def published(rng):
    """Every text the push carries out: lines, parts of packed files, names, messages. A secret that one commit adds and the next removes is published."""
    yield from (text for _, _, _, text in added(rng))
    yield from (text for _, _, name, _, text in packed(rng) if name is not None)
    yield from (path for _, path in names(rng))
    yield from (text for _, text in messages(rng))


def found_in(values, texts):
    """The values the texts hold. A value under 12 characters counts only where it stands alone, not inside a longer word."""
    long = [v for v in values if len(v) >= 12]
    short = {v: re.compile(rf"(?<![A-Za-z0-9]){re.escape(v)}(?![A-Za-z0-9])") for v in values if len(v) < 12}
    hits, part, size = set(), [], 0

    def look():
        text = "\n".join(part)
        hits.update(v for v in long if v not in hits and v in text)
        hits.update(v for v, rx in short.items() if v not in hits and v in text and rx.search(text))
        part.clear()

    for text in texts:      # in portions: a range with pictures in it is large
        part.append(text)
        size += len(text)
        if size > 8_000_000:
            look()
            size = 0
    look()
    return hits


def realm_names(root, hits, held):
    """A realm file's role and client NAMES are config, not secrets: where each sits, for review. One that also stands under a key that
    names a secret is a secret."""
    out = {}
    realm = os.path.join(root, "realm-rendered.json")
    if not os.path.exists(realm):
        return out

    def look(node, path):
        if isinstance(node, dict):
            for k, v in node.items():
                look(v, f"{path}.{k}")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                look(v, f"{path}[{i}]")
        elif isinstance(node, str) and node in hits and re.search(r"\.(name|realmRoles\[\d+\]|clientId)$", path) and not any(s for *_, s in held[node]):
            out.setdefault(node, []).append(path)

    with open(realm, encoding="utf-8", errors="ignore") as f:
        look(json.load(f), "realm")
    return out


def main():
    root, rng = os.environ["SECRETS_DIR"], os.environ["RANGE"]
    folder = read_folder(root) if os.path.isdir(root) else Folder()
    for file, why in sorted(folder.unread):
        print(f"   NOT READ: {printable(file)} ({why})")
    if not folder.held:
        # FAIL CLOSED: a value check over no values passes vacuously.
        print(f"SCAN REFUSED: 0 secret values to compare under {root} ({'none read' if os.path.isdir(root) else 'missing'}). "
              "Set WQ_SCAN_SECRETS to the folder that holds them on this machine and run it again.")
        return 2
    for file in sorted(folder.whole):
        print(f"   compared as a whole, what it holds inside is not read: {printable(file)}")
    for file, key, why in sorted(folder.left):
        print(f"   not compared: {printable(file)}: {printable(key)} ({why})")
    if folder.plain:
        print(f"   not compared: {len(folder.plain)} plain words, numbers and paths under keys that name no secret")
    hits = found_in(folder.held, published(rng))
    names_of_realm = realm_names(root, hits, folder.held)
    for paths in names_of_realm.values():
        for path in paths:
            print(f"   realm name (not a secret) at {path}")
    # An account NAME (a role a compose healthcheck or a design names) is config too, but only when EVERY place the value is
    # held is a user key: the same value under any other key (a password), on a bare line or in a PEM stays a secret.
    real = {}
    for v in hits:
        if v in names_of_realm:
            continue
        if all(user for _, _, user, _ in folder.held[v]):
            for file, place, *_ in sorted(folder.held[v]):
                print(f"   env name (not a secret) {printable(place)} in {printable(file)}")
            continue
        real[v] = folder.held[v]
    print(f"{len(folder.held)} values checked: {len(real)} secret value(s) in added lines")
    for line in sorted({f"{printable(file)}: {printable(place)}" for places in real.values() for file, place, *_ in places}):
        print(f"   {line}")
    if folder.unread:
        print(f"SCAN REFUSED: {len(folder.unread)} file(s) of the local secret values cannot be read (named above). Keep what one holds in a file this can "
              "read, or move it out of the folder, and run again.")
        return 2
    return 1 if real else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:      # a check that could not run is refused (2), never clean; its message may hold a value
        print(f"value check failed: {type(e).__name__}", file=sys.stderr)
        sys.exit(2)
