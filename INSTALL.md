# Install the door

**Deutsch:** [docs/de/INSTALL.md](docs/de/INSTALL.md)

You need Linux, Docker with Compose 2.24 or newer, `openssl`, and 1.8 GB of free memory. No command here needs
`sudo` if your user may use Docker. Type every command in the folder of this repository.

## 1. The host name

Choose the name people will type, for example `login.example.org`. **It cannot be changed later**: every passkey is made for this
one name. For a trial on your own computer take `door.localhost`; browsers lead every name that ends in `.localhost` to
your own computer.

```bash
cp .env.example .env
mkdir -m 700 private      # for certificates, keys and secrets; git leaves it out
```

Write the name into `.env`: `DOOR_HOST=door.localhost`.

## 2. The certificate

There is no way without TLS, for a trial neither.

**For a trial**, make one yourself:

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj "/CN=door.localhost" \
  -addext "subjectAltName=DNS:door.localhost" -keyout private/key.pem -out private/cert.pem
```

Your browser does not know this certificate. Clicking the warning away is not enough: on such a page Chrome and its
relatives refuse passkeys. Add `private/cert.pem` to the certificates your browser trusts (in its settings, under
"certificates", as an authority), and take it out again after the trial.

**For real**, use a certificate from an authority browsers know, for example Let's Encrypt: the file with the whole chain
(`fullchain.pem`) and its key (`privkey.pem`). After each renewal: `docker compose restart door`.

**Between the door and its database** there is TLS too, with a certificate and a password only these two use. Make them once, for a
trial and for real alike:

```bash
mkdir -m 700 private/data
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj "/CN=data" \
  -addext "subjectAltName=DNS:data" -keyout private/data/key.pem -out private/data/certificate.pem
(umask 077; openssl rand -hex 32 > private/data/password)
```

Then in `.env` (a path that begins with `./` starts at this folder):

```bash
DOOR_CERTIFICATE=./private/cert.pem
DOOR_CERTIFICATE_KEY=./private/key.pem
DOOR_DATA_FILES=./private/data
```

Both containers run as "nobody" (65534), a user who owns nothing on your computer, never as root and never as you. They read your
key files through the group 1000. On most computers that is the first person's own group: `id -g` says yours. If it prints 1000,
let the group read these files:

```bash
chmod 640 private/key.pem private/data/key.pem private/data/password
```

If it prints another number, give that right to the group 1000 alone (`setfacl` is in the package `acl`):

```bash
setfacl -m g:1000:r private/key.pem private/data/key.pem private/data/password
```

The same goes for the key of a real certificate, again after each renewal, and for the file with Google's secret.

## 3. The first person

As it comes, nobody can make an account. The simplest way in is to let new people in while only your own computer
reaches the door, and to close it again. Before the **first** start write into `.env`:

```bash
DOOR_NEW_PEOPLE=true
```

```bash
docker compose up -d --build --wait door
```

Open `https://door.localhost` (your own name), choose "Create an account", and make your passkey. If your name is a real one,
it must lead to this computer for that moment: a line `127.0.0.1 login.example.org` in `/etc/hosts` does it.

While the door is open to new people, anybody who reaches it can make an account for any address they type: the address is
what they typed, and nobody has checked it. The person it belongs to then cannot join through Google. So keep it open only as
long as you need it, and invite people by letter afterwards.

Everything in `.env` below "at the first start" is read once, when the data is made. So to close the door to new people
again, go to the desk (next section) and type:

```bash
kc update realms/door -s registrationAllowed=false
kc update identity-provider/instances/google -r door -s 'firstBrokerLoginFlowAlias=outside sign-in, new people false'
kc get users -r door --fields username,createdTimestamp      # who is in: only you?
```

Leave out this step if everybody who reaches the page may have an account.

## The operator's desk

The running door has no administration. For your work you close the door, open the desk, and make an administrator for this one
hour. The desk listens on this computer only.

```bash
docker compose stop door
docker compose run --rm desk bootstrap-admin user --optimized --username desk      # asks for a password, twice
docker compose up -d --wait desk
kc() { docker compose exec desk /opt/keycloak/bin/kcadm.sh "$@" --config /tmp/kcadm.config; }
```

Only with a certificate you made yourself, so that the tool trusts it:

```bash
docker compose exec desk keytool -importcert -noprompt -alias door -file /run/secrets/certificate.pem -keystore /tmp/trust.p12 -storepass changeit
kc config truststore --trustpass changeit /tmp/trust.p12
```

Sign in with your own host name; the port is 8443 here in any case:

```bash
kc config credentials --server https://door.localhost:8443 --realm master --user desk
```

Do your work. Then take the administrator away and open the door:

```bash
kc get users -r master -q username=desk --fields id
kc delete users/THE-ID-IT-PRINTED -r master
docker compose rm -sf desk
docker compose up -d --wait door
```

## Open it to others

In `.env`, `DOOR_ADDRESS=0.0.0.0` lets every computer that reaches yours reach the door. Then `docker compose up -d --wait door`.
Do this after the first person is in and the door is closed to strangers.

## Let somebody else in

**With a letter.** If you have a mail account that can send, Keycloak sends the person a link that is good for one hour, and
behind it they make their passkey. Whoever reads that letter first gets in, so use an address only the person reads. At the
desk, once:

```bash
kc update realms/door -s smtpServer.host=mail.example.org -s smtpServer.port=465 -s smtpServer.ssl=true \
  -s smtpServer.auth=true -s smtpServer.user=me -s 'smtpServer.password=${vault.mail}' -s smtpServer.from=me@example.org
```

The password belongs in a file, not in the command: add a fourth secret to `compose.yml`, beside Google's, with the target
`door_mail`. Then for each person:

```bash
kc create users -r door -s email=person@example.org -s enabled=true -i          # prints the person's id
kc update users/THE-ID/execute-actions-email -r door -b '["webauthn-register-passwordless"]'
```

**Without a mail account.** Tell the person when, let new people in at the desk (`registrationAllowed=true`), open the door,
and close it when they are in. In that time anybody who reaches the page can make an account, so look at the list of users
afterwards.

## Google

1. In Google's [Cloud Console](https://console.cloud.google.com/) make a project, fill in its consent screen, and make an OAuth
   client of the type "Web application". Its one authorised redirect address is
   `https://YOUR-HOST-NAME/realms/door/broker/google/endpoint` (with `:PORT` after the name if you declared one).
2. Google shows a client id and a secret. Put the secret, and nothing else, into a file only you can read, then open it to the group as in part 2:
   `(umask 077; printf %s 'THE-SECRET' > private/google)`. Your shell may remember that line; an editor does not.
3. In `.env`: `DOOR_GOOGLE_CLIENT_ID=...` and `DOOR_GOOGLE_SECRET=./private/google`.
4. Before the first start, that is all. Later, at the desk:

```bash
kc update identity-provider/instances/google -r door -s enabled=true -s config.clientId=THE-CLIENT-ID
```

Google's console and its rules change, and no test here signs in at Google. Try it once yourself.

While new people are not let in, Google's button works only for people who have an account here with the same e-mail address:
the first time they are asked for their passkey, and then the two are joined.

## Your first application

It needs OpenID Connect with PKCE (S256). Its settings are the address `https://YOUR-HOST-NAME/realms/door` and the client id
`app`; there is no secret. Before the first start write the one exact address it is called back at into `.env`
(`DOOR_APP_REDIRECT=https://app.example.org/callback`), or later at the desk:

```bash
kc get clients -r door -q clientId=app --fields id
kc update clients/THE-ID -r door -s enabled=true -s 'redirectUris=["https://app.example.org/callback"]'
```

Know people by `sub`. The e-mail address in a token is what somebody typed ([README.md](README.md#what-it-keeps)).

## Somebody lost their device

1. **They have a second passkey**, or Google joined to the account: they sign in with it, and remove the lost key at
   `/realms/door/account`.
2. **They have neither.** Make sure it is the person, not somebody who writes in their name. At the desk remove the lost key,
   then send a new letter as above:

```bash
kc get users -r door -q email=person@example.org --fields id
kc get users/THE-ID/credentials -r door --fields id,type,userLabel
kc delete users/THE-ID/credentials/THE-KEYS-ID -r door
```

   Without a mail account there is no way back into the same account. Delete it, and let the person make a new one; for
   your applications that is a new person.
3. **Recovery codes** are off. With `DOOR_RECOVERY_CODES=true` before the first start, people can make a list of
   codes at `/realms/door/account`. It is your choice: a code lets in whoever holds it and knows the e-mail address, with no device
   at all, and can be typed into a false page. **Switched on, they let anybody see whether an e-mail address has an account here.**
   The sign-in page then asks for that address first, with the passkey below it: Keycloak puts them in this order. Whoever has a
   passkey is asked for that after the address, and finds the code behind "Another way". People choose their language on the first
   page: chosen on the page that asks for the code, it leads to the passkey instead.

   Later, at the desk. **A door first started with 1.0.0 needs [its repair](CHANGELOG.md#repair-a-door-first-started-with-100)
   before this**, whatever version runs it now: with codes on, the steps it was made with let strangers in.

```bash
kc update realms/door -s 'browserFlow=sign in, recovery codes true'
kc update authentication/required-actions/CONFIGURE_RECOVERY_AUTHN_CODES -r door -s enabled=true
```

## Copy, update, take away

**Copy.** Every account and every passkey is in the database, on this one computer. Make a copy each day people changed something,
and keep it on another computer; the door may stay open meanwhile:

```bash
(umask 077; docker compose exec -T data pg_dump -U postgres --clean --if-exists door > private/copy.sql)
```

It holds everybody's e-mail address and the keys that sign every token. Keep it as you keep the key of your house.

**Back from the copy**, on this computer or on a new one with the same host name and the same version of this repository.
It replaces what is there, also what a newer version added since; if the copy cannot be read, it says so and what is there stays.
On a new computer do steps 1 and 2 above first:

```bash
docker compose stop door
docker compose up -d --wait data
docker compose exec -T data psql -U postgres -q -c 'drop database if exists door_copy' -c 'create database door_copy owner door'
docker compose exec -T data psql -U postgres -d door_copy -q -1 -v ON_ERROR_STOP=1 < private/copy.sql \
  && docker compose exec -T data psql -U postgres -q -c 'drop database door with (force)' -c 'alter database door_copy rename to door'
docker compose up -d --build --wait door
```

A copy brings back the steps of the sign-in, too: one that 1.0.0 made needs
[the repair](CHANGELOG.md#repair-a-door-first-started-with-100) again.

**Update.** Nothing updates itself. A newer version of this repository names a newer Keycloak: copy the data,
`git pull`, `docker compose up -d --build --wait door`. Keycloak changes the data for the new version, and there is no way
back but your copy: `git checkout` the version you came from, for example `v1.0.0`, and bring the copy back with the commands
above, not with those of the older page. The database stays PostgreSQL 18 until a release says otherwise and says how.

**Take away.** `docker compose down --volumes` removes the door and **every account**. The files in `private/` are yours to delete.
