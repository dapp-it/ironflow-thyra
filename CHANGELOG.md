# Changelog

What each version brings, newest first. A version is released when its signed tag `v<version>` is in this repository.

## 1.0.1

- **Bringing a copy back works after an update too.** What a newer version had added stood in its way, and nothing was
  brought back. The commands in INSTALL.md make a new database of the copy and put it in place of the old one only when that
  worked, so a broken copy changes nothing (#2).
- **The scan before a push reads every value of the local secrets folder**, whatever file it stands in, and says what it does
  not compare (#8). It knows the names of more secret files, `.env.production`, `id_ed25519` and `.pfx` among them (#9). The
  scanners are those of ironflow-omphalos 2.1.1, and so is the scan for human dignity.

## 1.0.0

The first release, a sign-in page for your applications, without passwords:

- one file that starts Keycloak and its database, both as their makers ship them, closed until you open it;
- the settings of the sign-in: a passkey, and Google where you declare it;
- its colours and words, in English and German;
- a way to run it in a closed box, for a door nobody can knock on.

Nothing in it is certified.
