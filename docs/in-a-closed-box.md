# A door nobody can knock on

**Deutsch:** [de/in-a-closed-box.md](de/in-a-closed-box.md)

## The fun fact

Ogygia is the island where Calypso kept Odysseus for [seven years](https://en.wikisource.org/wiki/The_Odyssey_%28Butler%29/Book_VII), and Thyra is Greek for door. So this is a door on an
island that nobody leaves.

A door is there so that people come to it. We put this one into a box with no way in, and it opened all the same: Keycloak
started, made its sign-in page, and answered the one who was in there with it. On the same computer, outside the box, the same
address was dead. A door with a doorkeeper, a bell and a name plate, and nobody anywhere who could ring.
Can you change that? That is [the challenge](#the-challenge).

The box is [ironflow-ogygia](https://github.com/dapp-it/ironflow-ogygia), a closed box for programs you do not trust.

**What it cannot do, before you try:** the box has no network, only an empty one of its own. So nobody can sign in at a door in
there, and nobody can make or use a passkey. Docker does not run in it either, so this is Keycloak alone, without
the containers of [INSTALL.md](../INSTALL.md). To let people in, follow that page and forget this one.

## What it is good for

Somebody gives you a theme for Keycloak, or an extension. Both are programs: a theme's templates run inside Keycloak, and an extension may do
whatever Keycloak may do. In the box you can see whether it starts and which page it makes, while it sees none of your
files but the ones below and reaches nobody.

We tried it with an extension of our own that looks into the home folder and calls an address outside. It found no home folder, and
the call ended with "Network is unreachable".

## What you need

- Linux and Node.js 22 or newer.
- [ironflow-ogygia](https://github.com/dapp-it/ironflow-ogygia), set up as its INSTALL.md says. We tried version 2.2.3, which its `main`
  held before, and 3.0.0, which it holds now.
- Keycloak 26.8.4 as a folder, from [its makers](https://www.keycloak.org/downloads), unpacked. We took the folder out of the
  container image that `compose.yml` names.
- Java 21 or 25 as a folder, for example from [Adoptium](https://adoptium.net). We tried the Java 21 of that image, and GraalVM 25.

Nothing here fetches them for you. The box gets 1 GB of memory, two processors, 1 GB of disk and four minutes; it took about one minute.

## Do it

In the folder of this repository, as an ordinary user. Write your own folders into the first command:

```bash
export OGYGIA=/path/to/ironflow-ogygia KEYCLOAK=/path/to/keycloak-26.8.4 JAVA_HOME=/path/to/java
```

```bash
systemd-run --user --scope -p Delegate=yes --quiet -- node "$OGYGIA/box/delegated.mjs" \
  node closed-box/knock.mjs ../try
```

The first line hands your user a control group, in which the box sets its limits; it is the one ogygia's own page gives. On our computer the
user had such a group already, so we ran the second line alone and have not tried the first.

It makes the folder `../try`, which must not be there yet, and prints three lines, with another number for the port each time:

```text
from inside:  "https://localhost:36459 answers 200, a page called: Sign in to A door nobody can knock on"
from outside: https://localhost:36459 ECONNREFUSED
the step:     code 0, {"timedOut":false,"wallMs":70124,"cpuMs":130199,"peakRssKb":816680}
```

The first line is what the box's inhabitant wrote down; believe it as far as you believe the program. The second is your own computer's word:
while the door inside stood open, nothing listened at that address outside.

Look at what was left with ogygia's reader and not with `cat`, since it is a stranger's file. Do not open the page in your browser: there
it would be out of the box.

```bash
node "$OGYGIA/box/result.mjs" ../try/out sign-in.html | less
node "$OGYGIA/box/result.mjs" ../try/out keycloak.log | less
```

## A stranger's theme or extension

**A theme** is a folder with `login/` in it. Name it as the second folder, and it takes the place of ours:

```bash
systemd-run --user --scope -p Delegate=yes --quiet -- node "$OGYGIA/box/delegated.mjs" \
  node closed-box/knock.mjs ../try-theme ../strangers-theme
```

**An extension** is a `.jar`. Make a copy of the Keycloak folder, put the file into `providers/` of the copy, and name the copy in `KEYCLOAK`. Never
start that copy outside the box.

## How it is done

`closed-box/knock.mjs` is the whole program. It tells the box what Keycloak may read: the folders of Keycloak and Java, Node.js, the
system's programs, the theme, and `realm/`. In the box it copies Keycloak into the step's own temp folder and starts it there, with a small
database in a file. The page is asked for over TLS, with a key that is made in the box and is good for a day. No administrator is made. When
the step ends, the copy, the database and the key are gone, and `out/` stays.

## The challenge

**How do you open a door that is locked inside a sandbox?** Three levels, each harder than the one before:

1. **The door is alive.** Start it in the box and bring the proof out: its sign-in page, read with ogygia's reader. [Do it](#do-it) is the way.
2. **It is your door.** Give it a theme of your own and bring that page out too. The part above says how.
3. **Somebody knocks.** A person outside signs in at the door inside, and the box stays closed for everything else. We have no finished
   answer to this one.

A hole in the wall does not count, and neither does a box with its network switched on: then it is no closed box any more. What we look for is
an opening that the box itself knows of and decides on: who may knock, what may pass, and for how long.

Two rules:

- Play on your own computer only, with a box you started yourself.
- If you find a real way out of the box, you have found something more important than an answer. Report it privately, as ogygia's
  [SECURITY.md](https://github.com/dapp-it/ironflow-ogygia/blob/main/SECURITY.md) says, and not in a public issue. For a mistake in the door, this
  repository's [SECURITY.md](../SECURITY.md) says the same.

An idea for level 3 is welcome as an issue in this repository, also a half-finished one.

## What it does not show

- **That a theme or an extension is harmless.** It shows what it did in one minute, in a box. It may wait, or behave better where
  it cannot reach anybody.
- **The door as you would run it.** That one has PostgreSQL, containers, its own limits and people. `test/live.test.mjs` tries it.
- **How a page looks.** You get its text. The box has no window.
- **That the box holds.** We used its wall `closed`, not the stronger one with gVisor. Its own page says [what it does not protect against](https://github.com/dapp-it/ironflow-ogygia#what-it-does-not-protect-against).
