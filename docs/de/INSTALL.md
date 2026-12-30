# Die Tür einrichten

**English:** [INSTALL.md](../../INSTALL.md)

Sie brauchen Linux, Docker mit Compose 2.24 oder neuer, `openssl`, und 1,8 GB freien Speicher. Kein Befehl
hier braucht `sudo`, wenn Ihr Benutzer Docker verwenden darf. Tippen Sie jeden Befehl im Ordner dieses Repositorys.

## 1. Der Rechnername

Wählen Sie den Namen, den man eintippen wird, zum Beispiel `login.example.org`. **Er lässt sich später nicht ändern**: Jeder Passkey
gilt für diesen einen Namen. Für einen Versuch auf dem eigenen Computer nehmen Sie `door.localhost`; Browser führen jeden Namen,
der auf `.localhost` endet, zu Ihrem eigenen Computer.

```bash
cp .env.example .env
mkdir -m 700 private      # für Zertifikate, Schlüssel und Geheimnisse; git lässt ihn aus
```

Schreiben Sie den Namen in `.env`: `DOOR_HOST=door.localhost`.

## 2. Das Zertifikat

Ohne TLS geht es nicht, auch nicht für einen Versuch.

**Für einen Versuch** machen Sie selbst eines:

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj "/CN=door.localhost" \
  -addext "subjectAltName=DNS:door.localhost" -keyout private/key.pem -out private/cert.pem
```

Ihr Browser kennt dieses Zertifikat nicht. Die Warnung wegzuklicken genügt nicht: Auf so einer Seite verweigern Chrome und seine
Verwandten Passkeys. Nehmen Sie `private/cert.pem` in die Zertifikate auf, denen Ihr Browser vertraut (in seinen Einstellungen
unter „Zertifikate“, als Zertifizierungsstelle), und nehmen Sie es nach dem Versuch wieder heraus.

**Für den Betrieb** nehmen Sie ein Zertifikat einer Stelle, die Browser kennen, zum Beispiel Let's Encrypt: die Datei mit der
ganzen Kette (`fullchain.pem`) und ihren Schlüssel (`privkey.pem`). Nach jeder Erneuerung: `docker compose restart door`.

**Zwischen der Tür und ihrer Datenbank** gibt es auch TLS, mit einem Zertifikat und einem Passwort, die nur diese beiden benutzen.
Machen Sie sie einmal, für einen Versuch genauso wie für den Betrieb:

```bash
mkdir -m 700 private/data
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj "/CN=data" \
  -addext "subjectAltName=DNS:data" -keyout private/data/key.pem -out private/data/certificate.pem
(umask 077; openssl rand -hex 32 > private/data/password)
```

Dann in `.env` (ein Pfad mit `./` am Anfang beginnt in diesem Ordner):

```bash
DOOR_CERTIFICATE=./private/cert.pem
DOOR_CERTIFICATE_KEY=./private/key.pem
DOOR_DATA_FILES=./private/data
```

Beide Container laufen als „nobody“ (65534), ein Benutzer, dem auf Ihrem Computer nichts gehört, nie als Root und nie als Sie. Ihre
Schlüsseldateien lesen sie über die Gruppe 1000. Auf den meisten Computern ist das die eigene Gruppe des ersten Menschen dort:
`id -g` nennt Ihre. Kommt 1000 heraus, lassen Sie die Gruppe diese Dateien lesen:

```bash
chmod 640 private/key.pem private/data/key.pem private/data/password
```

Kommt eine andere Zahl heraus, geben Sie dieses Recht nur der Gruppe 1000 (`setfacl` steckt im Paket `acl`):

```bash
setfacl -m g:1000:r private/key.pem private/data/key.pem private/data/password
```

Dasselbe gilt für den Schlüssel eines wirklichen Zertifikats, nach jeder Erneuerung neu, und für die Datei mit Googles Geheimnis.

## 3. Der erste Mensch

So wie es kommt, kann niemand ein Konto anlegen. Der einfachste Weg hinein: Lassen Sie neue Menschen ein, solange nur Ihr eigener
Computer die Tür erreicht, und schließen Sie sie wieder. Schreiben Sie vor dem **ersten** Start in `.env`:

```bash
DOOR_NEW_PEOPLE=true
```

```bash
docker compose up -d --build --wait door
```

Öffnen Sie `https://door.localhost` (Ihren eigenen Namen), wählen Sie „Konto anlegen“ und legen Sie Ihren Passkey an. Ist Ihr Name ein
wirklicher, muss er für diesen Augenblick zu diesem Computer führen: Eine Zeile `127.0.0.1 login.example.org` in `/etc/hosts` tut es.

Solange die Tür für neue Menschen offen steht, kann jeder, der sie erreicht, ein Konto für jede Adresse anlegen, die er eintippt:
Die Adresse ist nur eingetippt, niemand hat sie geprüft. Der Mensch, dem sie gehört, kann dann nicht über Google dazukommen.
Lassen Sie sie also nur so lange offen wie nötig, und laden Sie danach per Brief ein.

Alles in `.env` unter „at the first start“ wird einmal gelesen, wenn die Daten entstehen. Um die Tür für neue Menschen wieder zu
schließen, gehen Sie also an den Schreibtisch (nächster Abschnitt) und tippen:

```bash
kc update realms/door -s registrationAllowed=false
kc update identity-provider/instances/google -r door -s 'firstBrokerLoginFlowAlias=outside sign-in, new people false'
kc get users -r door --fields username,createdTimestamp      # wer ist drin: nur Sie?
```

Lassen Sie diesen Schritt weg, wenn jeder ein Konto haben darf, der die Seite erreicht.

## Der Schreibtisch des Betreibers

Die laufende Tür hat keine Verwaltung. Für Ihre Arbeit schließen Sie die Tür, öffnen den Schreibtisch und machen für diese eine
Stunde einen Verwalter. Der Schreibtisch ist nur von diesem Computer aus zu erreichen.

```bash
docker compose stop door
docker compose run --rm desk bootstrap-admin user --optimized --username desk      # fragt zweimal nach einem Passwort
docker compose up -d --wait desk
kc() { docker compose exec desk /opt/keycloak/bin/kcadm.sh "$@" --config /tmp/kcadm.config; }
```

Nur mit einem selbst gemachten Zertifikat, damit das Werkzeug ihm vertraut:

```bash
docker compose exec desk keytool -importcert -noprompt -alias door -file /run/secrets/certificate.pem -keystore /tmp/trust.p12 -storepass changeit
kc config truststore --trustpass changeit /tmp/trust.p12
```

Melden Sie sich mit Ihrem eigenen Rechnernamen an; der Port ist hier in jedem Fall 8443:

```bash
kc config credentials --server https://door.localhost:8443 --realm master --user desk
```

Tun Sie Ihre Arbeit. Danach nehmen Sie den Verwalter weg und öffnen die Tür:

```bash
kc get users -r master -q username=desk --fields id
kc delete users/THE-ID-IT-PRINTED -r master
docker compose rm -sf desk
docker compose up -d --wait door
```

## Für andere öffnen

In `.env` lässt `DOOR_ADDRESS=0.0.0.0` jeden Computer an die Tür, der Ihren erreicht. Danach `docker compose up -d --wait door`.
Tun Sie das, wenn der erste Mensch drin ist und die Tür für Fremde zu.

## Jemand anderen einlassen

**Mit einem Brief.** Haben Sie ein Mailkonto, das senden kann, dann schickt Keycloak dem Menschen einen Link, der eine Stunde gilt,
und dahinter legt er seinen Passkey an. Wer diesen Brief zuerst liest, kommt hinein; nehmen Sie also eine Adresse, die nur dieser
Mensch liest. Einmal am Schreibtisch:

```bash
kc update realms/door -s smtpServer.host=mail.example.org -s smtpServer.port=465 -s smtpServer.ssl=true \
  -s smtpServer.auth=true -s smtpServer.user=me -s 'smtpServer.password=${vault.mail}' -s smtpServer.from=me@example.org
```

Das Passwort gehört in eine Datei, nicht in den Befehl: Fügen Sie `compose.yml` ein viertes Secret hinzu, neben dem von Google, mit
dem Ziel `door_mail`. Dann für jeden Menschen:

```bash
kc create users -r door -s email=person@example.org -s enabled=true -i          # gibt die Kennung des Menschen aus
kc update users/THE-ID/execute-actions-email -r door -b '["webauthn-register-passwordless"]'
```

**Ohne Mailkonto.** Sagen Sie dem Menschen, wann, lassen Sie am Schreibtisch neue Menschen ein (`registrationAllowed=true`), öffnen
Sie die Tür, und schließen Sie sie, wenn er drin ist. In dieser Zeit kann jeder ein Konto anlegen, der die Seite erreicht; sehen
Sie danach also die Liste der Benutzer an.

## Google

1. Legen Sie in Googles [Cloud Console](https://console.cloud.google.com/) ein Projekt an, füllen Sie den Zustimmungsbildschirm aus, und
   machen Sie einen OAuth-Client der Art „Webanwendung“. Seine einzige erlaubte Weiterleitungsadresse ist
   `https://IHR-RECHNERNAME/realms/door/broker/google/endpoint` (mit `:PORT` nach dem Namen, wenn Sie einen angegeben haben).
2. Google zeigt eine Client-ID und ein Geheimnis. Legen Sie das Geheimnis, und sonst nichts, in eine Datei, die nur Sie lesen können, und öffnen Sie sie dann der Gruppe wie in Teil 2:
   `(umask 077; printf %s 'THE-SECRET' > private/google)`. Ihre Shell merkt sich diese Zeile vielleicht; ein Editor nicht.
3. In `.env`: `DOOR_GOOGLE_CLIENT_ID=...` und `DOOR_GOOGLE_SECRET=./private/google`.
4. Vor dem ersten Start ist das alles. Später, am Schreibtisch:

```bash
kc update identity-provider/instances/google -r door -s enabled=true -s config.clientId=THE-CLIENT-ID
```

Googles Konsole und Googles Regeln ändern sich, und kein Test hier meldet sich bei Google an. Versuchen Sie es einmal selbst.

Solange neue Menschen nicht eingelassen werden, hilft Googles Knopf nur denen, die hier ein Konto mit derselben E-Mail-Adresse haben:
Beim ersten Mal werden sie nach ihrem Passkey gefragt, dann sind beide verbunden.

## Ihre erste Anwendung

Sie braucht OpenID Connect mit PKCE (S256). Ihre Einstellungen sind die Adresse `https://IHR-RECHNERNAME/realms/door` und die
Client-ID `app`; ein Geheimnis gibt es nicht. Schreiben Sie vor dem ersten Start die eine genaue Adresse, an die sie zurückgerufen
wird, in `.env` (`DOOR_APP_REDIRECT=https://app.example.org/callback`), oder später am Schreibtisch:

```bash
kc get clients -r door -q clientId=app --fields id
kc update clients/THE-ID -r door -s enabled=true -s 'redirectUris=["https://app.example.org/callback"]'
```

Erkennen Sie Menschen an `sub`. Die E-Mail-Adresse in einem Token ist, was jemand eingetippt hat
([README.md](README.md#was-es-aufbewahrt)).

## Jemand hat sein Gerät verloren

1. **Es gibt einen zweiten Passkey**, oder Google ist mit dem Konto verbunden: Der Mensch meldet sich damit an und entfernt den
   verlorenen Schlüssel unter `/realms/door/account`.
2. **Es gibt beides nicht.** Vergewissern Sie sich, dass es der Mensch ist und nicht jemand, der in seinem Namen schreibt. Entfernen
   Sie am Schreibtisch den verlorenen Schlüssel, und schicken Sie dann einen neuen Brief wie oben:

```bash
kc get users -r door -q email=person@example.org --fields id
kc get users/THE-ID/credentials -r door --fields id,type,userLabel
kc delete users/THE-ID/credentials/THE-KEYS-ID -r door
```

   Ohne Mailkonto führt kein Weg in dasselbe Konto zurück. Löschen Sie es, und lassen Sie den Menschen ein neues anlegen; für Ihre
   Anwendungen ist das ein neuer Mensch.
3. **Wiederherstellungscodes** sind aus. Mit `DOOR_RECOVERY_CODES=true` vor dem ersten Start kann man sich unter
   `/realms/door/account` eine Liste von Codes machen. Das ist Ihre Entscheidung: Ein Code lässt jeden hinein, der ihn hat und die
   E-Mail-Adresse kennt, ganz ohne Gerät, und er lässt sich auf einer falschen Seite eintippen. **Sind sie an, kann jeder sehen,
   ob eine E-Mail-Adresse hier ein Konto hat.** Die Anmeldeseite fragt dann zuerst nach dieser Adresse, der Passkey steht darunter:
   Keycloak ordnet es so. Wer einen Passkey hat, wird nach der Adresse nach diesem gefragt und findet den Code hinter „Anderer
   Weg“. Die Sprache wählt man auf der ersten Seite: Auf der Seite, die nach dem Code fragt, führt die Wahl zum Passkey.

   Später, am Schreibtisch. **Eine Tür, die zuerst mit 1.0.0 gestartet wurde, braucht vorher
   [ihre Reparatur](../../CHANGELOG.md#repair-a-door-first-started-with-100)** (englisch), gleich welche Version jetzt läuft: Sind
   Codes an, lassen die Schritte, mit denen sie angelegt wurde, Fremde hinein.

```bash
kc update realms/door -s 'browserFlow=sign in, recovery codes true'
kc update authentication/required-actions/CONFIGURE_RECOVERY_AUTHN_CODES -r door -s enabled=true
```

## Kopieren, erneuern, wegnehmen

**Kopieren.** Jedes Konto und jeder Passkey steht in der Datenbank, auf diesem einen Computer. Machen Sie an jedem Tag, an dem jemand
etwas geändert hat, eine Kopie, und bewahren Sie sie auf einem anderen Computer auf; die Tür darf dabei offen bleiben:

```bash
(umask 077; docker compose exec -T data pg_dump -U postgres --clean --if-exists door > private/copy.sql)
```

Darin stehen die E-Mail-Adressen aller und die Schlüssel, die jedes Token unterschreiben. Verwahren Sie es wie Ihren Hausschlüssel.

**Zurück von der Kopie**, auf diesem Computer oder auf einem neuen mit demselben Hostnamen und derselben Fassung dieses
Repositorys. Was da ist, wird ersetzt, auch was eine neuere Fassung seither dazugelegt hat; lässt sich die Kopie nicht lesen, sagt
es das, und was da ist, bleibt. Auf einem neuen Computer kommen zuerst die Schritte 1 und 2 von oben:

```bash
docker compose stop door
docker compose up -d --wait data
docker compose exec -T data psql -U postgres -q -c 'drop database if exists door_copy' -c 'create database door_copy owner door'
docker compose exec -T data psql -U postgres -d door_copy -q -1 -v ON_ERROR_STOP=1 < private/copy.sql \
  && docker compose exec -T data psql -U postgres -q -c 'drop database door with (force)' -c 'alter database door_copy rename to door'
docker compose up -d --build --wait door
```

Eine Kopie bringt auch die Schritte der Anmeldung zurück: Eine, die mit 1.0.0 gemacht wurde, braucht danach wieder
[die Reparatur](../../CHANGELOG.md#repair-a-door-first-started-with-100) (englisch).

**Erneuern.** Nichts erneuert sich von selbst. Eine neuere Fassung dieses Repositorys nennt ein neueres Keycloak: Kopieren Sie die
Daten, dann `git pull` und `docker compose up -d --build --wait door`. Keycloak stellt die Daten auf die neue Fassung um, und zurück
führt nur Ihre Kopie: Holen Sie mit `git checkout` die Fassung, von der Sie kamen, zum Beispiel `v1.0.0`, und spielen Sie die Kopie mit
den Befehlen von oben zurück, nicht mit denen der älteren Seite. Die Datenbank bleibt PostgreSQL 18, bis eine Veröffentlichung etwas anderes sagt und dazu, wie.

**Wegnehmen.** `docker compose down --volumes` entfernt die Tür und **alle Konten**. Die Dateien in `private/` löschen Sie selbst.
