#!/usr/bin/env bash
# Secret scan of everything a push would publish.
#
#   WQ_SCAN_REPO=<checkout> WQ_SCAN_RANGE=<revision or range> WQ_SCAN_SECRETS=<folder> WQ_PRIVATE_WORDS=<list> bash secret-scan.sh
#
#   WQ_SCAN_REPO      the checkout to scan; default, the one of the current folder
#   WQ_SCAN_RANGE     a range <base>..HEAD, or a bare revision: everything it reaches, the root commit included. The first push of a
#                     repository is scanned by a bare revision (HEAD): <root>..HEAD leaves the root commit out. Without it the scan reads
#                     origin/<branch>..HEAD, <branch> its first argument (default: Iron-Flow's)
#   WQ_SCAN_SECRETS   the folder of the local secret values; it lies on the machine only (default: Iron-Flow's own place)
#   WQ_PRIVATE_WORDS  the list of private words, outside every repository; it has no default
#   WQ_SCAN_CI=1      in CI, where neither of those two is: leaves both checks out, says so, and ends with "CI SCAN PASSED", never with the
#                     two words a push waits for
#   WQ_SCAN_READ      blob ids, space-separated: packed files a person read, since this machine cannot look into them
#   WQ_SCAN_BY_COMMIT=1  adds the hit count of each commit (a history audit; counts only)
#
# Exit 0: clean (or only names for review: realm role and client names, by JSON path, and account names held ONLY under *_USER or
# *_USERNAME keys, by key and file). 1: do not push. 2: a wrong call, or SCAN REFUSED: a check could not run, and that is never clean.
# Run it ALONE, read the result, and only then push.
#
# Four checks over everything a push publishes: the added lines of every commit and of the range's net diff (files git calls binary
# and what merges wrote included), the commit messages and the other headers of a commit but who made it, the names of the files, and the parts of packed files (range_lines.py, beside
# this file, reads them all):
#   1. secret-looking paths: secrets/, .env and its kinds, keys, keystores, password files, and the word "credentials" in a file's basename
#      unless the file is source;
#   2. secret-looking patterns: token families, private keys, and assignments to a NAME holding token|secret|password|passwd|api_key|
#      private_key|credential in any case (env, JSON, escaped JSON), a password with marks in it included;
#   3. every value held in the folder of the local secret values (local_values.py, beside this file, reads them; a file of that folder it
#      cannot read is named, and the scan is refused);
#   4. the private words.
# It prints counts and masked locations, never a value and never a word. A packed file this machine cannot look into is named with its
# blob: the scan says nothing about what is in it, and is not clean until a person who read it names that blob in WQ_SCAN_READ.
#
# THE CHECKER IS CHECKED FIRST: before each scan planted.py, beside this file, lets this very script read a throwaway repository with one
# planted mistake of every kind, and one without any. If it does not tell them apart it has no say: SCAN REFUSED.
# No variable leaves that test out; planted.py's own runs do, with --planted, and they never print SCAN CLEAN.
#
# A private JWK (a JSON object with a "kty" or "crv" member and a "d" member of 40+ base64url characters, a pretty-printed one and an
# escaped one inside a JSON or YAML string too) is found by its CONTENT, whatever the file is called or whatever is around it. The one
# exception: development keys a repository publishes on purpose. They are named in ONE list (DEV_KEY_LIST below, read at the end of the
# range), and a hit is excused only when the file is named there AND holds the key whose public thumbprint (RFC 7638) is named for it: no
# pattern, one file at a time. A repository without that list excuses nothing. A range that changes the list says so.
# A private key in base64 PKCS#8 (what Java's PrivateKey.getEncoded() gives) is found by its CONTENT too, in any file, test code included,
# with no excuse, and so are the bodies of PKCS#1 (RSA, DSA) and SEC1 (EC) keys without their PEM lines and any of the three in hex DER.
# Not seen, decided: a password of plain words or with a blank in it (it reads like any sentence), one in the test code's own made-up data, one
# without quotes in source code (it reads like code), a bare private scalar (in hex or base64 it looks like a digest), a key cut into pieces under 40 characters, hex with
# separators.
set -euo pipefail

# Every git below reads each commit as it was made, as a push sends it: range_lines.py, as_made.
export GIT_NO_REPLACE_OBJECTS=1 GIT_GRAFT_FILE=/dev/null GIT_SHALLOW_FILE=/dev/null
export GIT_CONFIG_PARAMETERS="${GIT_CONFIG_PARAMETERS:+$GIT_CONFIG_PARAMETERS }'core.commitgraph'='false' 'i18n.logoutputencoding'='UTF-8' 'log.showsignature'='false' 'advice.graftfiledeprecated'='false'"
# The runs planted.py makes of this scan, and nobody else, leave its own test out: a word of the call, never of the environment, which a
# shell hands on to every scan it starts.
PLANTED=""
if [[ "${1:-}" == --planted ]]; then PLANTED=1; shift; fi
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"   # range_lines.py, the reader of the range, lies beside this script
REPO="${WQ_SCAN_REPO:-$(git rev-parse --show-toplevel 2>/dev/null || true)}"
[[ -n "$REPO" && -d "$REPO" ]] || { echo "secret-scan: not inside a git checkout; set WQ_SCAN_REPO" >&2; exit 2; }
cd "$REPO"
COMMON="$(git rev-parse --path-format=absolute --git-common-dir)"
MAIN_ROOT="$(dirname "$COMMON")"
SECRETS="${WQ_SCAN_SECRETS:-$MAIN_ROOT/experiments/workqueue/secrets}"
BRANCH=${1:-roadmap-execution-plan-phase-2}
CI="${WQ_SCAN_CI:-}"
[[ -z "$CI" || "$CI" == 1 ]] || { echo "secret-scan: WQ_SCAN_CI is 1 or unset (it is '$CI')" >&2; exit 2; }
if [[ -n "${WQ_SCAN_RANGE:-}" ]]; then R=$WQ_SCAN_RANGE; else git fetch -q origin "$BRANCH"; R="origin/$BRANCH..HEAD"; fi
# A range git cannot resolve would otherwise scan an empty diff and print SCAN CLEAN.
git rev-list --count "$R" >/dev/null || { echo "secret-scan: git cannot resolve the range '$R'" >&2; exit 2; }
if [[ -z "$PLANTED" ]]; then
  python3 -IB "$HERE/planted.py" "${BASH_SOURCE[0]}" || { echo; echo "SCAN REFUSED: the scan does not pass its own test on this machine; do not push"; exit 2; }
fi
echo "repo $(pwd)"
if [[ "$R" == *..* ]]; then echo "range $R: $(git rev-list --count "$R") commits, $(git diff --name-only "$R" | wc -l) files"
else echo "range $R (a bare revision, root commit included): $(git rev-list --count "$R") commits, $(git ls-tree -r --name-only "$R" | wc -l) files in its tree"; fi
if [[ -n "$CI" ]]; then echo "secret values: none in CI (WQ_SCAN_CI=1)"; else echo "secret values from $SECRETS"; fi
status=0
# The paths of a changed file that look like secret files. Every rule but one is a pattern on the whole path (secrets/, .env,
# keys, keystores, id_rsa), as it always was. The word "credentials" is judged on the BASENAME: a directory named
# credentials/ flags everything under it, and a file whose basename contains the word is flagged unless it is SOURCE, by an
# explicit extension list (a Java class StsS3CredentialsService.java names the concept and holds none; its CONTENT still goes
# through the pattern and value checks below). Fail closed: an unknown extension, none at all, a leading-dot name and a
# trailing dot count as data.
# The names a tool gives its secret file (an .env of one environment, an SSH key, a keystore, a password file, a cluster's or Terraform's state)
# are flagged too, unless the file is source by its extension or an .env that says it is an example.
SOURCE_EXTENSIONS='java kt ts tsx js mjs py go sh md'
KEY_PLACES='(^|/)secrets/|\.env$|\.key$|\.pem$|\.pk8$|\.p12$|\.jks$|id_rsa|(^|/)credentials/'
TOOL_FILES='\.env\.[^/]*$|\.envrc$|(^|[/._-])id_(dsa|ecdsa|ed25519|xmss)[^/]*$'
TOOL_FILES+='|\.(pfx|pkcs12|keystore|jceks|bks|bcfks|kdbx?|ppk|p8|keytab|agekey|kubeconfig|tfstate)$|\.tfstate\.[^/]*$'
TOOL_FILES+='|(^|/)([._]netrc|\.pgpass|\.htpasswd|\.pypirc|\.vault-token|\.dockercfg|\.s3cfg|\.boto|\.my\.cnf|kubeconfig([._-][^/]*)?)$'
TOOL_FILES+='|(^|/)\.(ssh|gnupg)/|(^|/)\.docker/config\.json$|(^|/)\.kube/config$'
AN_EXAMPLE='\.env\.(example|sample|template|dist|tpl)$'
is_source() {   # by an exact word of the list, never a substring of it ("java kt" is no extension)
  local ext="" allowed
  [[ "$1" == ?*.* ]] && ext="${1##*.}"
  for allowed in $SOURCE_EXTENSIONS; do
    [[ "$ext" == "$allowed" ]] && return 0
  done
  return 1
}
suspicious_paths() (   # a shell of its own, for nocasematch; matched in this shell, because a process for each name is slow over many files
  shopt -s nocasematch
  local path base lower
  while IFS= read -r path; do
    [[ -n "$path" ]] || continue
    if [[ "$path" =~ $KEY_PLACES ]]; then
      echo "$path"
      continue
    fi
    base="${path##*/}"
    lower="${base,,}"
    if [[ "$path" =~ $TOOL_FILES && ! "$path" =~ $AN_EXAMPLE ]] && { [[ "$lower" == .env.* ]] || ! is_source "$lower"; }; then
      echo "$path"
      continue
    fi
    if [[ "$lower" == *credentials* ]]; then
      is_source "$lower" || echo "$path"
    fi
  done
)
echo "== suspicious paths"
flagged="$(python3 -IB "$HERE/range_lines.py" names "$R" | suspicious_paths)"
if [[ -n "$flagged" ]]; then printf '%s\n' "$flagged"; status=1; else echo none; fi
echo "== secret patterns"
# ONE pattern list (LITERAL_RULES + the assignment rule below), read over EVERY commit's own added lines AND over the net diff
# of the range. Prints the count, then masked locations (label, path:line, commit), never a matched value.
#  - per commit: a push publishes each commit of the range, so a secret added by one commit and removed by the next is NOT
#    clean (the net diff alone passed it). WQ_SCAN_BY_COMMIT=1 also prints the hit count of each commit (a history audit).
#  - the lines come from range_lines.py (hunk counts, b"\n" only, names with umlauts): one reader for this check and the private
#    words. grep answers "binary file matches" INSTEAD of the lines after a NUL.
#  - no grep at all, so a machine whose grep skips binary files cannot change the result.
pattern_rc=0
HERE="$HERE" RANGE="$R" BY_COMMIT="${WQ_SCAN_BY_COMMIT:-}" READ="${WQ_SCAN_READ:-}" python3 -IB - <<'EOF' || pattern_rc=$?
import base64, collections, hashlib, itertools, json, os, re, subprocess, sys

sys.path.insert(0, os.environ["HERE"])
from range_lines import added_by_source, messages, packed, printable, with_net_diff

# A literal shape, wherever it sits. (label, regex)
LITERAL_RULES = [
    ("private key block", re.compile(r"BEGIN [A-Z ]*PRIVATE KEY")),
    ("aws access key id", re.compile(r"AKIA(?!IOSFODNN7EXAMPLE)[0-9A-Z]{16}")),   # not AWS's own documented example key
    ("github token (ghp_ gho_ ghu_ ghs_ ghr_)", re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}")),
    ("github fine-grained token", re.compile(r"github_pat_[A-Za-z0-9_]{22,}")),
    ("slack token", re.compile(r"xox[bap]-|xox[a-z](?:\.xox[a-z])?-[A-Za-z0-9-]{10,}|xapp-\d-[A-Za-z0-9-]{10,}")),
    ("signing key", re.compile(r"signkey-[a-z]+-[0-9a-f]{20,}")),
    ("aws access key id", re.compile(r"(?<![A-Za-z0-9])(?:ASIA|ABIA|ACCA)(?!IOSFODNN7EXAMPLE)[A-Z2-7]{16}(?![A-Za-z0-9])")),      # of a role or a session
    ("slack webhook", re.compile(r"hooks\.slack\.com/(?:services|workflows)/T[A-Za-z0-9]{6,}/[AB][A-Za-z0-9]{6,}/(?!X{16})[A-Za-z0-9/]{16,}")),
    ("google api key", re.compile(r"(?<![A-Za-z0-9])AIza[A-Za-z0-9_-]{35}")),
    ("google client secret", re.compile(r"GOCSPX-[A-Za-z0-9_-]{20,}")),
    ("gitlab token", re.compile(r"(?<![A-Za-z0-9])gl(?:pat|oas|dt|rt|cbt|ptt|ft|imt|agent|soat|ffct)-(?=[A-Za-z_-]*\d)[A-Za-z0-9_-]{20,}")),
    ("npm token", re.compile(r"(?<![A-Za-z0-9])npm_[A-Za-z0-9]{36}")),
    ("stripe live key", re.compile(r"(?<![A-Za-z0-9])(?:sk|rk)_live_[A-Za-z0-9]{16,}")),
    ("anthropic key", re.compile(r"(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{20,}")),
    ("openai key", re.compile(r"(?<![A-Za-z0-9])sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})")),
    ("hugging face token", re.compile(r"(?<![A-Za-z0-9])hf_[A-Za-z0-9]{34}(?![A-Za-z0-9])")),
    ("sendgrid key", re.compile(r"(?<![A-Za-z0-9])SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{32,}")),
    ("pypi token", re.compile(r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{40,}")),
    ("docker hub token", re.compile(r"dckr_(?:pat|oat)_[A-Za-z0-9_-]{20,}")),
    ("digitalocean token", re.compile(r"do[opr]_v1_[a-f0-9]{64}")),
    ("vault token", re.compile(r"(?<![A-Za-z0-9])hv[sbr]\.(?=[A-Za-z_-]*\d)[A-Za-z0-9_-]{24,}")),
    ("age secret key", re.compile(r"AGE-SECRET-KEY-1[A-Z0-9]{58}")),
    ("azure storage key", re.compile(r"AccountKey=[A-Za-z0-9+/]{80,}")),
]

# The assignment rule: a NAME holding one of these words in ANY case, then = or :, then a value of 16+ characters. The NAME may be
# quoted ("NAME": "v") with the backslashes of JSON inside a JSON string (\"NAME\": \"v\"), and so may the value.
KEYWORD = re.compile(r"token|secret|password|passwd|api[_-]?key|private[_-]?key|credential", re.I)
NAME_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-")
VALUE = re.compile(r"[A-Za-z0-9+/_-]{16,}")
# A name that goes on past the keyword with one of these words is ABOUT a secret (TOKEN_FILE, secretName, PASSWORD_URL), not the
# secret. SECRET_KEY, SECRET_ID, TOKEN_VALUE are not in the list: they hold the secret.
NOT_THE_SECRET_SUFFIX = ("file", "path", "url", "uri", "type", "name", "prefix", "ref", "env", "var", "dir", "mount", "source",
                         "hash", "ttl", "expir", "polic", "endpoint", "provider", "claim", "header", "field", "count", "length",
                         "size", "param", "issuer", "audience", "scope", "mode", "enabled", "kind", "label", "version", "format",
                         "template", "service", "manager", "store", "cache", "location", "mapping")
# The list is read by its beginnings, so a word that only begins like one of them (TOKEN_REFRESH, tokenCached) is judged by whole words: the
# first after the keyword, or the last one of the name, is one of the list (or two of them in one word, or its plural).
ABOUT_WORD = re.compile("(?:" + "|".join((*NOT_THE_SECRET_SUFFIX, "environment", "variable", "directory", "reference", "counter", "country", "model")) + ")+(?:s|es|ed|ation|ry|y|ies)?")
WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
# A value that stands for a secret instead of being one (the <...>, ${VAR} and [REDACTED] forms never reach VALUE: they do not start
# with a value character).
PLACEHOLDER_WORDS = ("change-me", "changeme", "change_me", "replace-me", "replace_me", "redact", "example", "placeholder",
                     "dummy", "sample", "your-", "your_", "xxxx")
# The strict rule: these four, in lowercase, the name ENDING there, no quote between the name and the separator. They are hits with or
# without a digit in the value; every other name needs a digit in the value (see below).
LEGACY_NAMES = ("password", "passwd", "secret", "token")
# A code reference that has the strict rule's shape without being an assignment: `token:DeclareNftCollection` (a contract's
# prefix, a colon, an UpperCamel function name) and the key pattern `token:nftrole:*`. Only the TIGHT form is one - the name,
# ':' and the value with no quote or space between them (`token: value` is YAML, `token:"v"` and `token=v` are assignments) - and only
# letters in capitalised words (a digit, a hyphen, a lower-case-only or upper-case-only run is a value; so is one that a base64 '='
# pads), or a value that goes on with ':*'. The same words closed by a ')' are a name inside a parenthesis or a call
# (`reads as token=DeclareNftCollection)`), never a line of a config file; unquoted, so it is no string literal.
CODE_IDENTIFIER = re.compile(r"(?:[A-Z][a-z]+){2,}")
# Test code and fixtures hold made-up credentials by design, so the rule for every other name skips them. Not skipped there: the literal
# shapes above (a ghp_/AKIA value is a leak wherever it sits), the strict lowercase rule, and the check of the local secret values below.
TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|fixtures?|testdata|test-data)/|(^|/)(test_[^/]+\.py|[^/]+_test\.py|conftest\.py)$"
                       r"|\.(spec|test)\.[cm]?[jt]sx?$|(Tests?|IT)\.(java|kt)$|-vectors?\.json$")


# A private JWK by its content. The members of a private key are named in RFC 7517: "d" is the private part (an EC or OKP
# key's 43+ base64url characters, an RSA key's 340+). A "d" member that long, beside a "kty" or "crv" member in the SAME file's added
# text, is a private JWK; the backslashes of a JSON string holding one are allowed. The text of one file's added lines is judged
# together, so a pretty-printed key (one member a line) is found as well as a one-line key.
JWK_PRIVATE_MEMBER = re.compile(r'\\*"d\\*"\s*:\s*\\*"([A-Za-z0-9_-]{40,})')
JWK_KEY_MEMBER = re.compile(r'\\*"(?:kty|crv)\\*"\s*:')
DEV_KEY_LIST = "iron-enterprise/iron-auth/src/main/resources/de/dappit/iron/production/published-dev-keys.json"
_THUMBPRINT_MEMBERS = {"EC": ("crv", "kty", "x", "y"), "OKP": ("crv", "kty", "x"), "RSA": ("e", "kty", "n")}


def jwk_thumbprint(jwk):
    """RFC 7638: the SHA-256 of the key's PUBLIC members in their canonical form; None when the object is no key we can name."""
    members = _THUMBPRINT_MEMBERS.get(jwk.get("kty")) if isinstance(jwk, dict) else None
    if not members or any(not isinstance(jwk.get(m), str) for m in members):
        return None
    canonical = json.dumps({m: jwk[m] for m in members}, separators=(",", ":"), sort_keys=True)
    return base64.urlsafe_b64encode(hashlib.sha256(canonical.encode()).digest()).rstrip(b"=").decode()


def named_development_keys(rng):
    """{file: thumbprint} of the published development keys, from the list as it stands at the end of the range; {} when it is
    missing or unreadable (nothing is excused then: fail closed)."""
    end = rng.split("..")[-1] or "HEAD"
    shown = subprocess.run(["git", "show", f"{end}:{DEV_KEY_LIST}"], capture_output=True)
    if shown.returncode != 0:
        return {}
    try:
        return {k["seedFile"]: k["thumbprint"] for k in json.loads(shown.stdout)["keys"]}
    except (ValueError, KeyError, TypeError):
        return {}


def private_jwk_hits(path, added, development_keys):
    """(line number, excused path) per private JWK in the added lines of one file: excused is the path when the file is a named
    development key's file and holds exactly that key, else None (a hit). `added` is [(line number, text)] of the file."""
    text = "\n".join(t for _, t in added)
    if not JWK_KEY_MEMBER.search(text):
        return
    members = [(n, m) for n, t in added for m in JWK_PRIVATE_MEMBER.finditer(t)]
    if not members:
        return
    if path in development_keys:
        try:
            held = jwk_thumbprint(json.loads(text))
        except ValueError:
            held = None
        if held is not None and held == development_keys[path]:
            yield members[0][0], path
            return
    for n, _ in members:
        yield n, None


# A private key in base64 PKCS#8 (RFC 5208, RFC 5958: what Java's PrivateKey.getEncoded() and `openssl pkcs8 -topk8
# -outform DER` give) by its CONTENT, wherever it sits (test code too) and whatever it is called. Every place where a run of 40+ base64 characters (either
# alphabet) can begin a DER SEQUENCE ('M', then A-P) is decoded and read as the head of a PrivateKeyInfo: a SEQUENCE, the version
# INTEGER 0 or 1, the algorithm's SEQUENCE holding its OID, then the key's OCTET STRING. A public key (no version), a certificate, a
# signature or a hash never begins that way. The bodies of PKCS#1 and SEC1 keys and the hex forms: the next block, with what stays unseen.
DER_SEQUENCE_START = re.compile(r"(?=(M[A-P][A-Za-z0-9+/_-]{38,126}))")


def der_length(der, i):
    """(the DER length that starts at der[i], the index after it); (None, i) when none stands there."""
    if i >= len(der):
        return None, i
    if der[i] < 0x80:
        return der[i], i + 1
    n = der[i] & 0x7F
    if not 1 <= n <= 3 or i + 1 + n > len(der):
        return None, i
    return int.from_bytes(der[i + 1:i + 1 + n], "big"), i + 1 + n


def private_key_info(der):
    """SEQUENCE { INTEGER 0 or 1, SEQUENCE { OBJECT IDENTIFIER ... }, OCTET STRING ... }: the head of a PrivateKeyInfo."""
    if der[:1] != b"\x30":
        return False
    outer, i = der_length(der, 1)
    if outer is None or der[i:i + 3] not in (b"\x02\x01\x00", b"\x02\x01\x01") or der[i + 3:i + 4] != b"\x30":
        return False
    algorithm, j = der_length(der, i + 4)
    return algorithm is not None and der[j:j + 1] == b"\x06" and der[j + algorithm:j + algorithm + 1] == b"\x04"


# The same keys without their PKCS#8 wrapping, and any of the three in hex. A PKCS#1 RSAPrivateKey (RFC 8017, the body of a
# PEM "RSA PRIVATE KEY"; OpenSSL's DSA key begins the same way) is a SEQUENCE, the version INTEGER 0 or 1, then the modulus (or the
# prime p): an INTEGER of 64 bytes or more. A SEC1 ECPrivateKey (RFC 5915, the body of an "EC PRIVATE KEY") is a SEQUENCE, the version
# INTEGER 1, then the private scalar: an OCTET STRING of 14 to 72 bytes (secp112r1 up to sect571). Both are read wherever the PKCS#8
# head is; a public key, a certificate and a signature begin with neither (an RSAPublicKey's first INTEGER is its modulus, a
# signature's is r). All three heads are read in hex too, wherever a run of 40 or more hex digits (either case) begins with 30, a DER
# SEQUENCE. Not seen, decided: a private scalar on its own, in hex or in base64 (32 bytes of a key and the 32 bytes of a SHA-256 look
# the same, so no rule on content tells them apart, and the published ISO/IEC 18013-5 Annex D example stands beside a digest); a key cut
# into pieces shorter than 40 characters (a split is its writer's choice, and who splits a key on purpose gets past every reader of
# content: what stops that is that a test makes its key in its run); hex with separators.
HEX_DER_START = re.compile(r"(?=(30[0-9A-Fa-f]{38,254}))")


def rsa_private_key(der):
    """SEQUENCE { INTEGER 0 or 1, INTEGER of 64+ bytes ... }: the head of a PKCS#1 RSAPrivateKey (and of OpenSSL's DSA key)."""
    if der[:1] != b"\x30":
        return False
    outer, i = der_length(der, 1)
    if outer is None or der[i:i + 3] not in (b"\x02\x01\x00", b"\x02\x01\x01") or der[i + 3:i + 4] != b"\x02":
        return False
    modulus, _ = der_length(der, i + 4)
    return modulus is not None and modulus >= 64


def ec_private_key(der):
    """SEQUENCE { INTEGER 1, OCTET STRING of 14 to 72 bytes ... }: the head of a SEC1 ECPrivateKey."""
    if der[:1] != b"\x30":
        return False
    outer, i = der_length(der, 1)
    if outer is None or der[i:i + 4] != b"\x02\x01\x01\x04":
        return False
    scalar, _ = der_length(der, i + 4)
    return scalar is not None and 14 <= scalar <= 72


def any_private_key(der):
    return private_key_info(der) or rsa_private_key(der) or ec_private_key(der)


def from_base64(run):
    run = run.replace("-", "+").replace("_", "/")
    return base64.b64decode(run[:len(run) // 4 * 4])


def from_hex(run):
    return bytes.fromhex(run[:len(run) // 2 * 2])


def der_in(text, start, decode, head):
    """Whether a run that `start` finds in `text`, decoded, begins with `head`."""
    return any(head(decode(m.group(1))) for m in start.finditer(text))


def pkcs8_private_key_in(text):
    return der_in(text, DER_SEQUENCE_START, from_base64, private_key_info)


def skip_quote(line, i):
    while i < len(line) and line[i] == "\\":
        i += 1
    if i < len(line) and line[i] in "\"'":
        i += 1
    return i


def about_a_secret(rest):
    """Whether a name that goes on past the keyword with `rest` is about a secret instead of holding one."""
    rest = rest.lstrip("_.-")
    if not rest.lower().startswith(NOT_THE_SECRET_SUFFIX):
        return False
    words = WORDS.findall(rest)
    return any(ABOUT_WORD.fullmatch(w.lower()) for w in (words[0], words[-1]))


def drawn(segment):
    """Whether a part of a path is no name: base64 drawn at random changes between capitals, small letters and digits all the time."""
    kinds = ["d" if c.isdigit() else "u" if c.isupper() else "l" for c in segment if c.isalnum()]
    changes = sum(a != b for a, b in zip(kinds, kinds[1:]))
    return len(segment) >= 8 and "+" in segment or len(kinds) >= 10 and len(set(kinds)) == 3 and changes / (len(kinds) - 1) >= 0.45


def stands_for_a_secret(value):
    low = value.lower()
    if any(word in low for word in PLACEHOLDER_WORDS):
        return True
    if value.startswith("/") and not any(drawn(s) for s in value.split("/")):   # a file path
        return True
    if "/" in value and re.fullmatch(r"[a-z0-9_./-]+", value):   # a file path or a Vault path
        return True
    return bool(re.fullmatch(r"[A-Z][A-Z0-9]*(_[A-Z0-9]+)+", value))                        # the NAME of an environment variable


# A password with marks in it (!, #, $ and their like), 12 and more characters with a letter and a digit. The value is read up to its closing
# quote; without quotes it ends at a blank, and only a settings file or a text is read so: in source code an unquoted value is code.
MARK = re.compile(r"[!#$%^&*?~|=]")
SETTINGS_FILE = re.compile(r"(^|/)[^/.]+$|\.(env|ya?ml|properties|conf|cfg|cnf|ini|toml|txt|json|xml|service|list|log|envrc)$|(^|/)\.?env(\.[^/]*)?$")
# What has marks and is no password: a template, a URL, a version or a package, a moment, a hash sign before a name (a selector), a call, a
# pattern, an alias or a tag of YAML, an entity of HTML, a path with a * or a #, an e-mail address.
NO_PASSWORD = re.compile(r"""\$\{|\$\(|\{\{|<%|%\(|\#\{|@\{|\{[\w.:]*\}|%[sd]\b|%\w+%|://|\$[A-Z][A-Z0-9_]{2,}
    |^[\^~<>=v\s]*\d+(?:\.\d+)+[\w.+-]*$|^(?:npm|workspace|git|github|file|link|catalog|patch|portal|sha\d+)[:-]
    |^\d{4}-\d\d-\d\dT[\d:.]+|^[\#.][A-Za-z][\w-]*(?:[\#.>:~+][\w-]+)*$|^[\w.$-]+\(.*\)?$|\[[^\]]*-[^\]]*\]|\{\d+,?\d*\}|\\\\?[dwsbDWSB]|\(\?
    |\\\.|\(\^|\$\||^[*&!][A-Za-z][\w-]*$|&\#?\w+;|^[a-z0-9_./*\#?=&@:-]*/[a-z0-9_./*\#?=&@:-]*$|^[\w.+-]+@[\w-]+\.[\w.-]+$""", re.X)
CODE_MARKS = re.compile(r"=>|&&|\|\||==.|!=|->|::|\?\?|\?\.|^[=|&]")


def password_with_marks(line, name_at, value_at, k, path):
    """Whether the value at line[k] is a password with marks in it. value_at: where its quote stands (with the backslashes before it), or k."""
    if value_at != k:
        close = line[value_at:k]      # \\" closes what \\" opened
        end = line.find(close, k)
        while end > 0 and len(close) == 1 and line[end - 1] == "\\" and line[end - 2] != "\\":
            end = line.find(close, end + 1)
        value = line[k:end if end >= 0 else len(line)]
    elif SETTINGS_FILE.search(path):
        value = re.match(r"\S*", line[k:]).group()
        if line[:name_at].endswith(("?", "&")):      # a parameter of a URL ends at the next one
            value = value.split("&", 1)[0]
        value = value.rstrip(",;)\"'")
        if CODE_MARKS.search(value):
            return False
    else:
        return False
    value = value.removeprefix("{noop}")      # Spring's word for a password as it is
    return (len(value) >= 12 and not re.search(r"\s", value) and bool(re.search(r"[A-Za-z]", value)) and bool(re.search(r"\d", value))
            and bool(MARK.search(value)) and not NO_PASSWORD.search(value) and not any(word in value.lower() for word in PLACEHOLDER_WORDS))


def assignment_hits(line, path):
    seen = set()
    for m in KEYWORD.finditer(line):
        end = m.end()
        j = end
        while j < len(line) and j - end < 64 and line[j] in NAME_CHARS:
            j += 1
        if about_a_secret(line[end:j]):
            continue
        k = skip_quote(line, j)
        closing_quote = k != j
        while k < len(line) and line[k] in " \t":
            k += 1
        if k >= len(line) or line[k] not in ":=":
            continue
        if line[k] == "=" and line[k + 1:k + 2] == "=":   # a comparison
            continue
        tight = line[k] == ":" and k == j                  # token:Value - no quote or space before the ':'
        k += 1
        if line[k - 1] == ":" and line[k:k + 1] == "=":   # :=
            k += 1
            tight = False
        after_sep = k
        while k < len(line) and line[k] in " \t":
            k += 1
        value_at = k
        k = skip_quote(line, k)
        quoted = k != value_at
        tight = tight and not quoted and value_at == after_sep   # ... and none after it
        if k in seen:
            continue
        name_at = m.start()
        while name_at and line[name_at - 1] in NAME_CHARS:
            name_at -= 1
        legacy = m.group() in LEGACY_NAMES and j == end and not closing_quote
        if plain_value(line, k, path, legacy, quoted, tight) or (not TEST_PATH.search(path) and password_with_marks(line, name_at, value_at, k, path)):
            seen.add(k)
            yield "secret-looking assignment"


def plain_value(line, k, path, legacy, quoted, tight):
    """Whether line[k] begins a secret of 16 and more letters, digits and the marks of base64."""
    v = VALUE.match(line, k)
    if not v:
        return False
    value = v.group()
    has_digit = any(c.isdigit() for c in value)
    following = line[v.end():v.end() + 1]
    if following == "(" or (following == "." and not has_digit) or stands_for_a_secret(value):
        return False   # a call (getToken(..)), an identifier chain (Foo.class, a.b()), a placeholder, a path
    if legacy and not quoted and following != "=" and (
            (CODE_IDENTIFIER.fullmatch(value) and (tight or following == ")")) or (tight and line[v.end():v.end() + 2] == ":*")):
        return False   # a contract function or a key pattern (token:DeclareNftCollection, token:nftrole:*), an identifier closing a ')'
    if not legacy and (TEST_PATH.search(path) or not has_digit):
        return False   # test data, or a code identifier or plain word: a random secret of 16+ characters nearly always carries a digit
    return True


def line_hits(text, path):
    for label, rx in LITERAL_RULES:
        if rx.search(text):
            yield label
    if pkcs8_private_key_in(text):
        yield "private key (PKCS#8 in base64)"
    if der_in(text, DER_SEQUENCE_START, from_base64, rsa_private_key):
        yield "private key (PKCS#1 in base64)"
    if der_in(text, DER_SEQUENCE_START, from_base64, ec_private_key):
        yield "private key (SEC1 in base64)"
    if der_in(text, HEX_DER_START, from_hex, any_private_key):
        yield "private key (DER in hex)"
    yield from assignment_hits(text, path)


def main():
    rng, by_commit = os.environ["RANGE"], bool(os.environ.get("BY_COMMIT"))
    per_commit = collections.Counter()
    found = {}   # (path, digest of the line, label) -> where: a line seen twice counts once
    development_keys = named_development_keys(rng)
    excused = set()   # the files of the published development keys that this range adds or changes, as named
    closed = {}      # packed files nobody can look into here: (path, blob) -> why
    read = set(os.environ["READ"].split())      # the blobs of such files a person read, named in WQ_SCAN_READ
    end = rng.split("..")[-1] or "HEAD"

    def inside():      # a part of a packed file is judged like a file of its own
        for commit, path, name, lineno, text in packed(rng):
            if name is None:
                blob = subprocess.run(["git", "rev-parse", f"{commit or end}:{path}"], capture_output=True, text=True, check=True).stdout.strip()
                closed[(path, blob)] = text
            else:
                yield commit, f"{path}!{name}", lineno, text

    said = ((commit, "the commit message", n, text) for commit, all in messages(rng) for n, text in enumerate(all.split("\n"), 1))
    for stream in (*added_by_source(rng), inside(), said):
        for (commit, path), part in itertools.groupby(stream, key=lambda t: t[:2]):      # one file's added lines are judged together
            lines = [(lineno, text) for _, _, lineno, text in part]
            for lineno, text in lines:
                for label in line_hits(text, path):
                    digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
                    found.setdefault((path, digest, label), (label, path, lineno, commit))
                    if commit:
                        per_commit[commit] += 1
            for lineno, excused_path in private_jwk_hits(path, lines, development_keys):
                if excused_path:
                    excused.add(excused_path)
                    continue
                digest = hashlib.sha256("\n".join(t for _, t in lines).encode("utf-8", "replace")).hexdigest()
                found.setdefault((path, digest, "private JWK"), ("private JWK", path, lineno, commit))
                if commit:
                    per_commit[commit] += 1
    print(len(found))
    for (path, blob), why in sorted(closed.items()):
        if blob in read:
            print(f"   read by a person (WQ_SCAN_READ names blob {blob}): {printable(path)} ({why})")
        else:
            print(f"   NOT LOOKED INTO, read it yourself: {printable(path)} ({why}); once read, name its blob {blob} in WQ_SCAN_READ")
    for blob in sorted(read - {b for _, b in closed}):
        print(f"   WQ_SCAN_READ names {blob}: no packed file of this range that the scan could not read has it")
    for label, path, lineno, commit in sorted(found.values(), key=lambda t: (t[1], t[2]))[:50]:
        print(f"   {label}: {printable(path)}:{lineno}" + (f" (commit {commit[:12]})" if commit else " (net diff of the range)"))
    if len(found) > 50:
        print(f"   ... and {len(found) - 50} more")
    for path in sorted(excused):
        print(f"   published development key (named in the list, thumbprint matches; not a hit): {printable(path)}")
    touched = with_net_diff(rng, ["--format=", "--name-only", "--full-history", "--root", "--diff-merges=remerge"], ["--name-only"])
    if any(subprocess.run(["git", *argv, "--", DEV_KEY_LIST], capture_output=True, text=True, check=True).stdout.strip() for argv in touched):
        print(f"   NOTE the range changes the list of published development keys ({DEV_KEY_LIST}): judge each entry by hand")
    if by_commit:
        scanned = subprocess.run(["git", "rev-list", "--count", rng], capture_output=True, text=True, check=True)
        print(f"== {scanned.stdout.strip()} commits scanned, {len(per_commit)} with hits (counts only)")
        for commit, n in sorted(per_commit.items()):
            print(f"   commit {commit[:12]}: {n}")
    sys.exit(1 if found or any(blob not in read for _, blob in closed) else 0)


try:
    main()
except Exception as e:   # a scan that could not run is refused (2), never clean
    print(f"pattern check failed: {type(e).__name__}: {e}", file=sys.stderr)
    sys.exit(2)
EOF
if (( pattern_rc == 2 )); then echo; echo "SCAN REFUSED: the pattern check did not run; do not push"; exit 2; fi
(( pattern_rc == 0 )) || status=1
echo "== local secret values"
values_rc=0
if [[ -n "$CI" ]]; then echo "local secret values not checked here (WQ_SCAN_CI=1): they lie on the machine only; its pre-push hook checks them"; else
# local_values.py, beside this file, reads every file of the folder and says what it leaves out and what it cannot read.
RANGE="$R" SECRETS_DIR="$SECRETS" python3 -IB "$HERE/local_values.py" || values_rc=$?
fi
if (( values_rc == 2 )); then echo; echo "SCAN REFUSED — the value check did not run; do not push"; exit 2; fi
(( values_rc == 0 )) || status=1
# The private words. They live in ONE list outside every repository, in a folder with no repository above it, and WQ_PRIVATE_WORDS names
# it: this file has no default and never prints the list's place, so whoever runs the scan outside CI passes it. The check never prints
# a word: it names the file and line, the commit, or a masked file name. Read is everything the range carries out: the added lines of
# every commit and of the net diff (what was written while merging), the commit messages, and the names of the changed files, pictures
# and empty files included. No list named, a list that is missing, a list inside a worktree, or a list that holds nothing: refused like a
# check that did not run.
echo "== private words"
words_rc=0
if [[ -n "$CI" ]]; then echo "private words not checked here (WQ_SCAN_CI=1): the list lies on the machine only; its pre-push hook checks them"; else
HERE="$HERE" RANGE="$R" LIST="${WQ_PRIVATE_WORDS:-}" python3 -IB - <<'EOF' || words_rc=$?
import itertools, os, pathlib, re, subprocess, sys

sys.path.insert(0, os.environ["HERE"])
from range_lines import added, messages, names, packed, printable

named = os.environ["LIST"]
lst = pathlib.Path(named)
rng = os.environ["RANGE"]


def main():   # no message names the list's place: an output can land in a log, and a log in a commit
    if not named:
        print("SCAN REFUSED: WQ_PRIVATE_WORDS names no list. The private words lie on the machine only: name the list in "
              "WQ_PRIVATE_WORDS and run again (a CI run says WQ_SCAN_CI=1 instead).")
        return 2
    if not lst.is_file():
        print("SCAN REFUSED: the list WQ_PRIVATE_WORDS names is missing; a check over no words proves nothing.")
        return 2
    inside = subprocess.run(["git", "-C", str(lst.parent), "rev-parse", "--is-inside-work-tree"], capture_output=True, text=True)
    if inside.returncode == 0 and inside.stdout.strip() == "true":
        print("SCAN REFUSED: the private-words list WQ_PRIVATE_WORDS names lies inside a git worktree; a commit or a push of that "
              "repository would carry the words out. Move it to a folder with no repository above it and run again.")
        return 2
    words = [l.strip() for l in lst.read_text(encoding="utf-8", errors="ignore").splitlines()]
    words = [w for w in words if w and not w.startswith("#")]
    if not words:
        print("SCAN REFUSED: the private-words list WQ_PRIVATE_WORDS names is there and holds nothing; a check over no words proves nothing.")
        return 2
    rx = re.compile("|".join(re.escape(w) for w in sorted(set(words), key=len, reverse=True)), re.I)
    mask = lambda text: printable(rx.sub("***", text))
    at = lambda commit: f"commit {commit[:12]}" if commit else "net diff of the range"
    found = [f"{at(c)}: a private word in the commit message" for c, text in messages(rng) if rx.search(text)]
    seen = set()   # the net diff repeats what the commits carry: one place, one line
    for c, path in names(rng):
        if rx.search(path) and (path, None) not in seen:
            seen.add((path, None))
            found.append(f"{at(c)}: a private word in the file name {mask(path)}")
    inside = ((c, f"{path}!{name}", lineno, text) for c, path, name, lineno, text in packed(rng) if name is not None)
    for c, path, lineno, text in itertools.chain(added(rng), inside):
        if rx.search(text) and (path, text) not in seen:
            seen.add((path, text))
            found.append(f"{mask(path)}:{lineno} ({at(c)})")
    print(f"{len(words)} private words checked over the range: {len(found)} place(s)")
    for f in found[:50]:
        print(f"   {f}")
    if len(found) > 50:
        print(f"   ... and {len(found) - 50} more")
    return 1 if found else 0


try:
    sys.exit(main())
except Exception as e:   # a check that could not run is refused (2), never clean; its message may name the list's place
    print(f"private-words check failed: {type(e).__name__}", file=sys.stderr)
    sys.exit(2)
EOF
fi
if (( words_rc == 2 )); then echo; echo "SCAN REFUSED — the private-words check did not run; do not push"; exit 2; fi
(( words_rc == 0 )) || status=1
# A planted run never says the two words a push waits for.
if [[ -n "$PLANTED" ]]; then echo "PLANTED RUN: $status"; exit $status; fi
if [[ -n "$CI" ]]; then echo; [[ $status == 0 ]] && echo "CI SCAN PASSED" || echo "CI SCAN FOUND SOMETHING"; exit $status; fi
echo; [[ $status == 0 ]] && echo "SCAN CLEAN" || echo "SCAN FOUND SOMETHING — do not push"
exit $status
