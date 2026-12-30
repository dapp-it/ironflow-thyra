# ironflow-thyra

**Deutsch:** [docs/de/README.md](docs/de/README.md)

A sign-in page for your applications, without passwords. People sign in with a passkey: their phone, their laptop or a
security key, unlocked with a finger, a face or a PIN. If you want, they can also use Google.

It is [Keycloak](https://www.keycloak.org) with its database, [PostgreSQL](https://www.postgresql.org), both as their makers
ship them, and nothing else that runs: one file that starts them, their settings, and a few colours and words. There is no
sign-in program of ours in here. *Thyra* is Greek for door.

## In simple words

### What is it?

Think of the door of a house with many rooms. The rooms are your applications. Instead of a lock on every room there is one
door with one doorkeeper, who knows the people of the house. An application asks the doorkeeper "who is this?" and gets an
answer it can check. It never sees a key.

The key is a **passkey**. A device keeps it and never gives it away. The device shows only that it has the key, and only to
the address the key was made for. So there is nothing a person could type into a false page, and no list of passwords that
somebody could steal here.

### When do you need it?

- You run one or more applications for a family, a club, a small company, and they can sign people in with OpenID Connect.
- You do not want to keep passwords for anybody.

You do not need it for one application that already has passkeys of its own. It is the wrong tool for thousands of people:
[see below](#what-it-is-not-for).

### Why is it built this way?

- **Keycloak alone.** Many people read and mend Keycloak. A sign-in program of our own would have fewer readers.
- **Closed until you open it.** As it comes, only your own computer reaches it, nobody can make an account, Google is off and
  the administration is not there. Each of these you open yourself.
- **It asks rather than guesses.** A passkey is made for one host name and works at no other, for ever. So you must declare
  the name, and without it nothing starts.

## What people see

A page with one button, "Sign in with a passkey". Where you declared Google, its button and a sentence that says what Google
learns. Where you let new people in, a link to make an account: an e-mail address, then the passkey. English and German,
light and dark, also on a small phone.

People look after their own keys at `/realms/door/account`. The page where a passkey is made recommends a second one on
another device; nobody is forced.

## What it does

- **No password.** No page asks for one, and no step of a sign-in would take one. A program that asks for a token with a name
  and a password is refused.
- **The device checks the person** (finger, face, PIN), every time.
- **An outside sign-in proves nothing about an account here.** Somebody comes through Google with an e-mail address that is
  known here: they must first use the passkey of that account. Only then are the two joined.
- **Somebody new through Google makes a passkey too**, so that nobody depends on Google alone.
- **Sessions end**: after 30 minutes without use, after 8 hours in any case. A token is good for 5 minutes.
- **The two containers** run without root, without any capability, on a read-only file system, with limits on memory and
  processes. Keycloak offers one port, with TLS. The database has none on your computer: only Keycloak reaches it, over TLS.
- **The administration** is not in the running door. The operator opens it at a desk of its own, on this computer only, while
  the door is closed ([INSTALL.md](INSTALL.md#the-operators-desk)). No administrator stays behind.

## What Google learns

With Google's button undeclared: nothing. The pages load nothing from anybody else.

When somebody uses the button, their browser goes to Google. Google then learns who they are, that they sign in at your
address, when, and from which internet address and browser. This door asks Google for two things: who is signed in, as a
number of Google's, and the e-mail address. It does not ask for the name or the picture, would keep
none if they came, and keeps no token of Google. Whether you may offer this, and what you must tell people, depends on where you are;
that is yours to find out before you declare it.

## What it keeps

- For each person: the e-mail address, the public half of each passkey with the name they gave it, and their language.
- For 7 days: refused sign-ins, new accounts, and changes of keys, each with the time and the internet address. It keeps no list
  of who signed in when. Keycloak's own log (`docker compose logs`) also notes refused sign-ins.

**The e-mail address is not checked.** There is no mail server here, so somebody can write down an address that is not
theirs. Tokens say so (`email_verified` is false). An application must know people by `sub`, never by the e-mail address.

## What it is not for

- **More than one machine, or many people.** There is one Keycloak and one database, on one computer. When that computer stops,
  nobody signs in anywhere, and when its disk dies, every account and every passkey is gone but for your own copy
  ([INSTALL.md](INSTALL.md#copy-update-take-away)). Nothing here makes that copy for you.
- **A lost only key.** Somebody who loses the one device with their one passkey is out, unless they have a second key, or
  Google, or a recovery code, or you help ([INSTALL.md](INSTALL.md#somebody-lost-their-device)).
- **A computer that is not yours any more.** Whoever controls the computer this runs on controls every account.
- **A person who hands over their device and PIN**, and a program on the person's own device that acts for them.
- **Protection from being flooded.** Put something in front of it that can do that.
- A sign-in with a wallet is not part of it.

No independent expert has tested this. What the tests show, you can run yourself.

## The files

| File | What it is |
|---|---|
| `compose.yml` | how it is started: the door, the operator's desk, and the database |
| `.env.example` | everything you can declare |
| `data/` | the database's rules: who may speak to it, and its first start |
| `realm/door-realm.json` | Keycloak's settings: the steps of a sign-in, the passkey rules, times, the first application |
| `theme/` | colours, logo, words, and one template on Keycloak's own login page |
| `closed-box/` | one small program, for [a door nobody can knock on](#a-door-nobody-can-knock-on) only |
| `test/` | the tests |

To change the colours or add your logo, edit `theme/login/resources/css/door.css`; its first lines say how. To change a
sentence, edit `theme/login/messages/`. Then `docker compose restart door`.

## Start it

[INSTALL.md](INSTALL.md) goes step by step.

## Test it yourself

```bash
node --test test/settings.test.mjs      # reads the files; needs Node 22 or newer, nothing else
```

The live test starts the real container, and a real browser with a virtual device for the passkeys. It signs people in and tries what a
thief would try. It needs Docker, openssl and a [Playwright](https://playwright.dev) of yours with its Chromium; it fetches nothing itself.

```bash
DOOR_LIVE=1 DOOR_PLAYWRIGHT=/path/to/node_modules/playwright node --test test/live.test.mjs
```

It names everything it makes `door-test-1` or `door-test-2` and removes it afterwards. GitHub runs the first test only.
No test signs in at Google: that needs an account of Google's.

Releases follow semantic versioning. A version is released when its signed tag `v<version>` is in this repository.
[CHANGELOG.md](CHANGELOG.md) says what each one brings.

## A door nobody can knock on

A fun fact, with a use: this door also starts inside [ironflow-ogygia](https://github.com/dapp-it/ironflow-ogygia), a closed box for
programs you do not trust. Nobody can sign in there, but you can look at a stranger's theme without giving it your computer.
[docs/in-a-closed-box.md](docs/in-a-closed-box.md) shows how, and ends with a challenge: how do you open a door that is locked
inside a sandbox?

## Licence

Apache License 2.0. The full text is in [LICENSE](LICENSE) and the notices are in [NOTICE](NOTICE). Keycloak (the same licence)
and PostgreSQL (its own) are other people's work; you fetch them from their makers.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Report it privately, as [SECURITY.md](SECURITY.md) describes.

## Contributing

Open a pull request against `main`. `.github/CODEOWNERS` names who is asked to review it.
