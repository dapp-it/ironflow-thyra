"""Does the secret scan find what it looks for, here and now? The checker is checked first.

    python3 -I planted.py <secret-scan.sh>

Builds a throwaway repository with one planted mistake of every kind and one range without any, and lets the script read both with the
git, the python and the settings of this machine. Exit 0: it found every planted one and nothing in the clean range. 1: it did not, and
which. It proves the machine, not only the rules: a grep that skips binary files, or a git that shows no line of them, would let the
scan answer "clean".

Every planted value is put together while this runs, so none of them stands in this file."""
import base64
import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import zipfile


def made(seed, n):
    return hashlib.sha256(seed.encode()).hexdigest()[:n]


KEY, TOKEN, VALUE, WORD = "AK" + "IA" + "QWERTYUIOPASDFGH", "gh" + "p_" + "A" * 35 + "7", "v" + made("planted value", 24), "zq" + made("planted word", 8)
D = base64.urlsafe_b64encode(hashlib.sha256(b"planted key").digest()).rstrip(b"=").decode()
# An Ed25519 private key in base64 PKCS#8, as Java's PrivateKey.getEncoded() gives it: its 32 key bytes are drawn anew each run.
P8 = base64.b64encode(bytes.fromhex("302e020100300506032b657004220420") + os.urandom(32)).decode()
# The bodies of a PEM "RSA PRIVATE KEY" (PKCS#1) and "EC PRIVATE KEY" (SEC1) without their lines, and a key in hex DER. The heads
# stand here in pieces shorter than the scan reads; the key bytes are drawn anew each run.
P1 = base64.b64encode(bytes.fromhex("308204a4" "020100" "02820101" "00") + os.urandom(1190)).decode()
EC = base64.b64encode(bytes.fromhex("3077" "020101" "0420") + os.urandom(32) + bytes.fromhex("a00a0608" "2a8648ce" "3d030107") + os.urandom(70)).decode()
HEX = (bytes.fromhex("302e0201" "00300506" "032b6570" "04220420") + os.urandom(32)).hex()


def drawn(n):
    """n characters drawn anew each run: letters of both cases and digits, both in it."""
    while True:
        text = base64.b64encode(os.urandom(n)).decode().replace("+", "q").replace("/", "q")[:n]
        if re.search(r"\d.*[a-z]", text) and re.search(r"[A-Z]", text):
            return text


def pem(kind, body, width=64):
    """A PEM block. Its two marks are put together here."""
    lines = "\n".join(body[i:i + width] for i in range(0, len(body), width))
    return f"-----{'BEGIN'} {kind}-----\n{lines}\n-----{'END'} {kind}-----\n"


MARKED = f"{drawn(6)}#{drawn(4)}!{drawn(5)}"


def zipped(data, name="inside.txt"):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(name, data)
    return out.getvalue()


# name of the file -> (what is in it, what the scan must say)
PLANTED = {
    "plain.txt": (f"one\n{KEY}\n".encode(), "aws access key id: plain.txt:2"),
    "nul.bin": (b"a\0b\n" + TOKEN.encode() + b"\n", "github token (ghp_ gho_ ghu_ ghs_ ghr_): nul.bin:2"),
    "wide.txt": (KEY.encode("utf-16"), "aws access key id: wide.txt:1"),
    "marked.lock": (f"{KEY}\n".encode(), "aws access key id: marked.lock:1"),
    "packed.zip": (zipped(KEY), "aws access key id: packed.zip!inside.txt:1"),
    "packed.gz": (gzip.compress(TOKEN.encode()), "github token (ghp_ gho_ ghu_ ghs_ ghr_): packed.gz!:1"),
    "sheet.xlsm": (zipped(KEY, "cell.txt"), "aws access key id: sheet.xlsm!cell.txt:1"),      # a packed file is known by its bytes
    "box.bin": (zipped(gzip.compress(TOKEN.encode()), "inner.dat"), "github token (ghp_ gho_ ghu_ ghs_ ghr_): box.bin!inner.dat!:1"),
    "shut.dat": (b"7z\xbc\xaf\x27\x1c\0\x04", "NOT LOOKED INTO, read it yourself: shut.dat (no reader for this kind: 7z); once read, name its blob"),
    "note.txt": (b'{"kty":"EC","d":"' + D.encode() + b'"}\n', "private JWK: note.txt:1"),
    # a constant whose value stands on the line after its name
    "KeyTest.java": (f'    private static final String TEST_PRIVATE_KEY_PKCS8 =\n            \"{P8}\";\n'.encode(),
                     "private key (PKCS#8 in base64): KeyTest.java:2"),
    "rsa.txt": (f"{P1}\n".encode(), "private key (PKCS#1 in base64): rsa.txt:1"),
    "ec.yaml": (f"signing:\n  key: {EC}\n".encode(), "private key (SEC1 in base64): ec.yaml:2"),
    "HexKey.java": (f'    static final byte[] KEY = HexFormat.of().parseHex("{HEX}");\n'.encode(), "private key (DER in hex): HexKey.java:1"),
    "store.p12": (b"x", "store.p12"),
    "value.bin": (b"\0\n" + VALUE.encode() + b"\n", "planted.env: PLANTED"),
    "word.txt": (f"a {WORD} in a line\n".encode(), "word.txt:1 (commit"),
    f"{WORD}.png": (b"\x89PNG\0", "a private word in the file name ***.png"),
}
# The list of the published development keys (DEV_KEY_LIST of secret-scan.sh): a range that touches it says so, also when it is gone again.
KEY_LIST = "iron-enterprise/iron-auth/src/main/resources/de/dappit/iron/production/published-dev-keys.json"
ALSO = ["aws access key id: the commit message:3", "a private word in the commit message", "NOTE the range changes the list of published development keys"]

# Names of files that hold a secret by what they are; each file holds nothing but an x.
PATHS = (".env.production", "app.env.local", ".envrc", "id_ed25519", "deploy_id_ecdsa", "store.pfx", "release.keystore", "vault.kdbx", "putty.ppk", "AuthKey.p8",
         "store.jceks", "store.bks", "service.keytab", ".netrc", ".pgpass", ".htpasswd", ".pypirc", ".vault-token", "terraform.tfstate", "terraform.tfstate.backup",
         "kubeconfig", "prod.kubeconfig")
# Token families by their first letters, which stand here in two pieces. family -> (the token, the label the scan prints)
UP = "".join(c for c in base64.b32encode(os.urandom(20)).decode() if c.isalnum())[:16]
FAMILIES = {
    "sts": ("AS" + "IA" + UP, "aws access key id"),
    "google": ("AI" + "za" + drawn(35), "google api key"),
    "google-client": ("GOC" + "SPX-" + drawn(28), "google client secret"),
    "gitlab": ("gl" + "pat-" + drawn(20), "gitlab token"),
    "gitlab-runner": ("gl" + "rt-" + drawn(20), "gitlab token"),
    "npm": ("np" + "m_" + drawn(36), "npm token"),
    "stripe": ("sk" + "_live_" + drawn(24), "stripe live key"),
    "slack-app": ("xa" + "pp-1-" + drawn(24), "slack token"),
    "slack-config": ("xo" + "xe.xo" + "xp-1-" + drawn(24), "slack token"),
    "slack-hook": ("hooks.slack" + ".com/services/T0" + drawn(8) + "/B0" + drawn(8) + "/" + drawn(24), "slack webhook"),
    "anthropic": ("sk" + "-ant-api03-" + drawn(40), "anthropic key"),
    "openai": ("sk" + "-proj-" + drawn(40), "openai key"),
    "hugging-face": ("h" + "f_" + drawn(34), "hugging face token"),
    "sendgrid": ("S" + "G." + drawn(22) + "." + drawn(43), "sendgrid key"),
    "pypi": ("py" + "pi-AgEIcHlwaS5vcmc" + drawn(60), "pypi token"),
    "docker": ("dckr" + "_pat_" + drawn(27), "docker hub token"),
    "digitalocean": ("dop" + "_v1_" + os.urandom(32).hex(), "digitalocean token"),
    "vault": ("hv" + "s." + drawn(28), "vault token"),
    "age": ("AGE-SECRET" + "-KEY-1" + (UP * 4)[:58], "age secret key"),
    "azure": ("Account" + "Key=" + base64.b64encode(os.urandom(64)).decode(), "azure storage key"),
}
# Assignments the rule on names must see: the line, in a file of that name.
PASS, SECRET = "PASS" + "WORD", "SEC" + "RET"      # in two pieces, so that no line of this file is an assignment itself
ASSIGNED = {
    "refresh.yaml": "TOKEN" + f"_REFRESH={drawn(30)}\n",
    "cached.txt": "tok" + f"enCached: {drawn(30)}\n",
    "marks.txt": f"DB_{PASS}={MARKED}\n",
    "marks.json": '{"db' + f'{PASS.title()}": "{MARKED}"}}\n',
    "marks.properties": f"db.{PASS.lower()}={MARKED}\n",
    "Marks.java": f'    static final String DB_{PASS} = "{MARKED}";\n',
    "slash.txt": f"API_{SECRET}=/{drawn(12)}+{drawn(18)}\n",
    "padded.txt": f"API_{SECRET}={drawn(13)}A==\n",
    "noop.yaml": f"{PASS.lower()}: '{{noop}}{MARKED}'\n",
}
# What looks like one of those and is none. It lies in the clean range.
HARMLESS_PATHS = (".env.example", "app.env.template", "grid_ecdsa.txt", "keystore.md", "environment.txt", "state.tf")
HARMLESS = "\n".join((
    PASS.lower() + ": ${DB_1_VALUE:-none!}", PASS.lower() + ": '{{ vault_db_1_value! }}'", "token" + "Url=https://id.example.invalid/realms/r1?x=1#2",
    '"json' + 'webtoken-x": "^9.10.12-beta.1",', "token" + 'Pattern = "^[A-Za-z0-9]{8,}$"', PASS.lower() + 'Input = "#login-form1_field"',
    "token" + 'IssuedAt: "2026-01-01T00:00:00+00:00"', "secret" + " = compute(a1, b2)!!.value", "SECRET" + r"_NAMES='(^|/)x1/|\.env$|\.key$'", "token" + 'Color: "rgba(12,34,56,0.5)"',
    PASS.lower() + ": 'who1@mail.example.invalid'", "https://x.example.invalid/?token" + "=abc&id=1234567890&x=y#z", "SECRET" + "_FILE=/run/secrets/the-1st-file",
    "secret" + ": /var/run/secrets/tokens2/v1", "TOKEN" + "_REF=vault:kv/data/app#token1", "ASIA" + "PACIFICREGION", "np" + "m_config_registry", "gl" + "pat-example",
    PASS.lower() + ": *default_value_1", PASS.lower() + ' = "change-me-1!#"', PASS + "_RULES = 'at least 12 characters, 1 digit!'"
)) + "\n"

# The local secret values, one of every form a file of the folder can hold them in. name of the file in the folder -> (its bytes, what of it
# is published, what the scan must say: the file and the key it stands under, never the value). Every value is drawn anew each run.
BLOCK = base64.b64encode(bytes.fromhex("302e020100300506032b657004220420") + os.urandom(32)).decode()      # a private key's body: one line of 64
LONG = base64.b64encode(os.urandom(300)).decode()      # the body of a longer key, more than one line
STORE = b"\x30\x82\x09\x9a\x02\x01\x03\x00" + os.urandom(2400)      # a keystore: bytes, no text
V = {name: drawn(28) for name in ("beside", "yaml", "nested", "flow", "json", "deep", "pair", "large", "wide", "latin", "xml", "note", "zip", "tar", "linked",
                                  "kube", "hook", "escaped", "comment")}
PHRASE, MARKS, SHORT, SLASH, INURL = f"harbour {drawn(6)} lantern {drawn(5)}", f"{drawn(6)}#{drawn(5)}!{drawn(4)}", f"{drawn(6)}!9", "/" + drawn(30), drawn(20)


def tarred(name, data):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as t:
        entry = tarfile.TarInfo(name)
        entry.size = len(data)
        t.addfile(entry, io.BytesIO(data))
    return out.getvalue()


FORMS = {
    "beside-a-key.env": (f"FIRST_KEY=\"{pem('PRIVATE KEY', BLOCK)}\"\nDB_PASSWORD={V['beside']}\n".encode(), V["beside"], "beside-a-key.env: DB_PASSWORD"),
    "second-line.pem": (pem("RSA PRIVATE KEY", LONG).encode(), LONG[128:192], "second-line.pem: a private key"),
    "sealed-head.pem": (pem("EC PRIVATE KEY", LONG[:192]).replace("KEY-----\n", "KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\n\n", 1).encode(),
                        LONG[64:128], "sealed-head.pem: a private key"),
    "escaped.env": (("SIGNING=" + json.dumps(pem("PRIVATE KEY", V["escaped"] + LONG[200:236])) + "\n").encode(), V["escaped"] + LONG[200:236], "escaped.env: a private key"),
    "values.yaml": (f"db:\n  user: app\n  password: {V['yaml']}   # rotated\n".encode(), V["yaml"], "values.yaml: db.password"),
    "nested.yaml": (f"secrets:\n  one:\n    - text: '{V['nested']}'\n".encode(), V["nested"], "nested.yaml: secrets.one.text"),
    "flow.yaml": (f"db: {{user: app, password: {V['flow']}}}\n".encode(), V["flow"], "flow.yaml: db.password"),
    "values.json": (json.dumps({"db": {"password": V["json"]}}, indent=2).encode(), V["json"], "values.json: db.password"),
    "within.json": (json.dumps({"note": json.dumps({"client_secret": V["deep"]})}).encode(), V["deep"], "within.json: note.client_secret"),
    "pair.yaml": (f"env:\n  - name: API_TOKEN\n    value: {V['pair']}\n".encode(), V["pair"], "pair.yaml: env.API_TOKEN"),
    "large.env": (b"# a long file\n" * 20_000 + f"LAST_TOKEN={V['large']}\n".encode(), V["large"], "large.env: LAST_TOKEN"),
    "wide.env": (f"WIDE_TOKEN={V['wide']}\n".encode("utf-16"), V["wide"], "wide.env: WIDE_TOKEN"),
    "latin.env": (f"LATIN_PASSWORD=\u00fc{V['latin']}\n".encode("latin-1"), f"\u00fc{V['latin']}", "latin.env: LATIN_PASSWORD"),
    "comment.env": (f"API_KEY={V['comment']} # until spring\n".encode(), V["comment"], "comment.env: API_KEY"),
    "settings.xml": (f"<server><id>x</id><password>{V['xml']}</password></server>\n".encode(), V["xml"], "settings.xml: password"),
    "note.txt": (f"the way in is {V['note']} until spring\n".encode(), V["note"], "note.txt: line 1"),
    "phrase.env": (f'LOCK_PASSPHRASE="{PHRASE}"\n'.encode(), PHRASE, "phrase.env: LOCK_PASSPHRASE"),
    "marks.yaml": (f'password: "{MARKS}"\n'.encode(), MARKS, "marks.yaml: password"),
    "short.env": (f"PIN_PASSWORD={SHORT}\n".encode(), SHORT, "short.env: PIN_PASSWORD"),
    "slash.env": (f"SLASH_SECRET={SLASH}\n".encode(), SLASH, "slash.env: SLASH_SECRET"),
    "url.env": (f"DATABASE=https://app:{INURL}@db.example.invalid/app\n".encode(), INURL, "url.env: DATABASE, the password in its URL"),
    "hook.env": (f"HOOK=https://hooks.example.invalid/services/{V['hook']}\n".encode(), V["hook"], "hook.env: HOOK, a part of its URL"),
    "kube.yaml": (f"kind: Secret\ndata:\n  password: {base64.b64encode(V['kube'].encode()).decode()}\n".encode(), V["kube"], "kube.yaml: data.password, out of its base64"),
    "db_password": (f"{SHORT[::-1]}\n".encode(), SHORT[::-1], "db_password: the file's one line"),
    "box.zip": (zipped(f"A_TOKEN={V['zip']}\n", "a.env"), V["zip"], "box.zip!a.env: A_TOKEN"),
    "box.tgz": (tarred("b.env", f"B_TOKEN={V['tar']}\n".encode()), V["tar"], "box.tgz!b.env: B_TOKEN"),
    "store.p12": (STORE, STORE, "store.p12: the file as a whole"),
    "store.jks": (STORE[::-1], base64.encodebytes(STORE[::-1]), "store.jks: the file as a whole"),
}
# What stands in the folder and is no secret: a public key's parts, a certificate, names of things. It is published in the clean range.
PUBLIC = base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode()
PLAIN = {
    "public.json": json.dumps({"kty": "EC", "crv": "P-256", "x": PUBLIC, "d": base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode()}, indent=2),
    "names.yaml": "image: registry.example.invalid/keycloak-server:26.0.1\nsecretName: the-name-of-a-secret\nmapper: oidc-usermodel-attribute-mapper\nuser: app\n"
                  "password: postgres\n",
}
# Files of the folder nobody can look into here, beside one that opens.
SHUT = {"open.env": f"A_TOKEN={drawn(24)}\n".encode(), "shut.7z": b"7z\xbc\xaf\x27\x1c\0\x04", "torn.zip": zipped("A=b")[:40], "notes.pdf": b"%PDF-1.7\n",
        "vault.kdbx": b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5" + os.urandom(90), "message.asc": pem("PGP MESSAGE", LONG[:128]).encode(),
        "vault.yml": b"$ANSIBLE_VAULT;1.1;AES256\n" + os.urandom(40).hex().encode() + b"\n"}
PUBLISHED_PLAIN = f"{PUBLIC}\nregistry.example.invalid/keycloak-server:26.0.1 the-name-of-a-secret oidc-usermodel-attribute-mapper postgres app\n"


def main(script):
    with tempfile.TemporaryDirectory() as t:
        repo, secrets, words = os.path.join(t, "repo"), os.path.join(t, "secrets"), os.path.join(t, "words.txt")
        os.makedirs(secrets)

        def git(*args):
            subprocess.run(["git", "-C", repo, "-c", "user.name=planted", "-c", "user.email=planted@example.invalid", "-c", "commit.gpgsign=false",
                            "-c", "core.hooksPath=/dev/null", "-c", "core.autocrlf=false", *args], check=True, capture_output=True)

        def put(name, data):
            os.makedirs(os.path.dirname(os.path.join(repo, name)), exist_ok=True)
            with open(os.path.join(repo, name), "wb") as f:
                f.write(data)

        with open(os.path.join(secrets, "planted.env"), "w") as f:
            f.write(f"PLANTED={VALUE}\n")
        for name, (data, _, _) in FORMS.items():
            with open(os.path.join(secrets, name), "wb") as f:
                f.write(data)
        for name, text in PLAIN.items():
            with open(os.path.join(secrets, name), "w") as f:
                f.write(text)
        elsewhere = os.path.join(t, "elsewhere")      # a folder the folder of the values links to, and a link back
        os.makedirs(elsewhere)
        with open(os.path.join(elsewhere, "far.env"), "w") as f:
            f.write(f"FAR_TOKEN={V['linked']}\n")
        os.symlink(elsewhere, os.path.join(secrets, "linked"))
        os.symlink(secrets, os.path.join(elsewhere, "back"))
        with open(words, "w") as f:
            f.write(WORD + "\n")
        subprocess.run(["git", "init", "-q", repo], check=True, capture_output=True)
        put("a.txt", b"hello\n")
        put(".gitattributes", b"*.lock -diff\n")
        git("add", "-A")
        git("commit", "-q", "-m", "start")
        git("tag", "start")
        put("a.txt", b"hello\na harmless line\n" + PUBLISHED_PLAIN.encode())
        put("harmless.yaml", HARMLESS.encode())
        for name in HARMLESS_PATHS:
            put(name, b"x\n")
        put("b.bin", b"\0\x01 nothing here\n")
        put("c.zip", zipped("nothing here"))
        git("add", "-A")
        git("commit", "-q", "-m", "clean")
        git("tag", "clean")
        for name, (data, _) in PLANTED.items():
            put(name, data)
        for name, (_, shown, _) in FORMS.items():
            put(f"form-{name}", shown if isinstance(shown, bytes) else f"a\n{shown}\n".encode())
        put("form-linked", f"{V['linked']}\n".encode())
        for name in PATHS:
            put(name, b"x\n")
        for name, (token, _) in FAMILIES.items():
            put(f"family-{name}", f"it is {token} here\n".encode())
        for name, line in ASSIGNED.items():
            put(name, line.encode())
        put(KEY_LIST, b'{"keys": []}\n')
        git("add", "-A")
        git("commit", "-q", "-m", f"planted\n\n{KEY} {WORD}")
        git("rm", "-q", *PLANTED, "form-linked", *(f"form-{name}" for name in FORMS), *PATHS, *(f"family-{name}" for name in FAMILIES), *ASSIGNED, KEY_LIST)      # gone again: only who reads every commit sees them
        git("commit", "-q", "-m", "gone")
        git("replace", "HEAD~1", "clean")      # git shows another commit here than a push sends: every plant is behind it

        def scan(rng, values=secrets):
            env = {k: v for k, v in os.environ.items() if not k.startswith("WQ_")}
            env.update(WQ_SCAN_REPO=repo, WQ_SCAN_RANGE=rng, WQ_SCAN_SECRETS=values, WQ_PRIVATE_WORDS=words)
            return subprocess.run(["bash", os.path.abspath(script), "--planted"], capture_output=True, text=True, errors="replace", env=env, cwd=t)

        dirty, clean = scan("clean..HEAD"), scan("start..clean")
        # A revision of its own, as the hook gives it: what lies in the checkout beside it is no part of what goes out.
        put("a.txt", f"hello\n{KEY}\n".encode())
        put("beside.txt", f"{KEY}\n".encode())
        git("add", "beside.txt")
        beside, reached = scan("clean"), scan("HEAD")
        # A file of the folder that cannot be read: each is named, and the check over a range without any mistake is refused.
        shut = os.path.join(t, "shut")
        os.makedirs(os.path.join(shut, "in"))
        for name, data in SHUT.items():
            with open(os.path.join(shut, name), "wb") as f:
                f.write(data)
        os.symlink(os.path.join(t, "nowhere"), os.path.join(shut, "in", "gone.env"))
        refused = scan("start..clean", shut)
    expected = [*(says for _, says in PLANTED.values()), *ALSO, *(says for _, _, says in FORMS.values()), "linked/far.env: FAR_TOKEN",
                *(f"\n{name}\n" for name in PATHS), *(f"{label}: family-{name}:1" for name, (_, label) in FAMILIES.items()),
                *(f"secret-looking assignment: {name}:1" for name in ASSIGNED)]
    missed = [says for says in expected if says not in dirty.stdout]
    wrong = [f"it does not see a planted mistake: {one.replace(WORD, '***').strip()}" for one in missed]
    if dirty.returncode != 1:
        wrong.append(f"it ended with {dirty.returncode} over planted mistakes, not with 1")
    if clean.returncode != 0:
        wrong.append(f"it ended with {clean.returncode} over a range without any")
    for name in (*(n for n in SHUT if n != "open.env"), "in/gone.env"):
        if f"NOT READ: {name}" not in refused.stdout:
            wrong.append(f"it does not name a file of the local values it cannot read: {name}")
    if beside.returncode != 0:
        wrong.append(f"it ended with {beside.returncode} over a revision without any, beside a checkout that holds one")
    unseen = [says for says in expected if says not in reached.stdout]
    if unseen or reached.returncode != 1:
        wrong.append(f"it ended with {reached.returncode} over a revision that reaches the planted mistakes, {len(unseen)} of them not named")
    if refused.returncode != 2:
        wrong.append(f"it ended with {refused.returncode} over local values it cannot read, not with 2")
    told = [v for v in (VALUE, *V.values(), PHRASE, MARKS, SHORT, SLASH, INURL, MARKED, *(token for token, _ in FAMILIES.values())) if v in dirty.stdout + dirty.stderr + refused.stdout]
    if told:
        wrong.append(f"it printed {len(told)} value(s)")
    for one in wrong:
        print(f"   {one}")
    if clean.returncode != 0:      # nothing in that range is a secret, so what it names can be shown
        wrong += [f"the clean range: {line.strip()}" for line in clean.stdout.splitlines() if ".txt:" in line or ".yaml:" in line or line in HARMLESS_PATHS]
    for out in {(dirty.stderr if missed or dirty.returncode != 1 else "").strip()[-600:], (clean.stderr if clean.returncode else "").strip()[-600:]} - {""}:
        print(f"   it said: {out}")
    print(f"the scan tested itself first: {len(expected) - len(missed)} of {len(expected)} planted mistakes found, a clean range is {'clean' if clean.returncode == 0 else 'NOT clean'}")
    return 1 if wrong else 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    sys.exit(main(sys.argv[1]))
