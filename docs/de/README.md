# ironflow-thyra

**English:** [README.md](../../README.md)

Eine Anmeldeseite für Ihre Anwendungen, ohne Passwörter. Man meldet sich mit einem Passkey an: mit dem Telefon, dem Laptop oder
einem Sicherheitsschlüssel, entsperrt mit Finger, Gesicht oder PIN. Wenn Sie wollen, geht es auch mit Google.

Es ist [Keycloak](https://www.keycloak.org) mit seiner Datenbank, [PostgreSQL](https://www.postgresql.org), beide so, wie ihre Macher
sie ausliefern, und sonst läuft hier nichts: eine Datei, die sie startet, ihre Einstellungen und ein paar Farben und Wörter. Ein
Anmeldeprogramm von uns ist nicht dabei. *Thyra* ist griechisch für Tür.

## In einfachen Worten

### Was ist das?

Stellen Sie sich die Tür eines Hauses mit vielen Zimmern vor. Die Zimmer sind Ihre Anwendungen. Statt eines Schlosses an jedem
Zimmer gibt es eine Tür mit einem Pförtner, der die Leute des Hauses kennt. Eine Anwendung fragt den Pförtner: „Wer ist
das?“, und bekommt eine Antwort, die sie prüfen kann. Einen Schlüssel sieht sie nie.

Der Schlüssel ist ein **Passkey**. Ein Gerät verwahrt ihn und gibt ihn nie her. Es zeigt nur, dass es ihn hat, und nur der
Adresse, für die er gemacht wurde. So gibt es nichts, was jemand auf einer falschen Seite eintippen könnte, und hier liegt
keine Liste von Passwörtern, die man stehlen könnte.

### Wann brauchen Sie es?

- Sie betreiben eine oder mehrere Anwendungen für eine Familie, einen Verein, eine kleine Firma, und diese können Menschen
  über OpenID Connect anmelden.
- Sie wollen für niemanden Passwörter aufbewahren.

Für eine einzelne Anwendung, die selbst schon Passkeys kann, brauchen Sie es nicht. Für Tausende von Menschen ist es das
falsche Werkzeug: [siehe unten](#wofür-es-nicht-ist).

### Warum ist es so gebaut?

- **Nur Keycloak.** Viele Menschen lesen und verbessern Keycloak. Ein eigenes Anmeldeprogramm hätte weniger Leser.
- **Zu, bis Sie öffnen.** So wie es kommt, erreicht es nur Ihr eigener Computer, niemand kann ein Konto anlegen, Google ist aus,
  und die Verwaltung ist nicht da. Jedes davon öffnen Sie selbst.
- **Es fragt, statt zu raten.** Ein Passkey gilt für einen einzigen Rechnernamen und für keinen anderen, für immer. Deshalb
  müssen Sie den Namen angeben, und ohne ihn startet nichts.

## Was man sieht

Eine Seite mit einem Knopf, „Mit Passkey anmelden“. Wo Sie Google angegeben haben, dessen Knopf und ein Satz, der sagt, was
Google erfährt. Wo Sie neue Menschen einlassen, ein Link, um ein Konto anzulegen: eine E-Mail-Adresse, dann der Passkey. Deutsch
und Englisch, hell und dunkel, auch auf einem kleinen Telefon.

Um die eigenen Schlüssel kümmert man sich unter `/realms/door/account`. Die Seite, auf der ein Passkey entsteht, empfiehlt einen
zweiten auf einem anderen Gerät; gezwungen wird niemand.

## Was es tut

- **Kein Passwort.** Keine Seite fragt danach, und kein Schritt einer Anmeldung nähme eines an. Ein Programm, das mit Name und
  Passwort ein Token verlangt, wird abgewiesen.
- **Das Gerät prüft den Menschen** (Finger, Gesicht, PIN), jedes Mal.
- **Eine Anmeldung von außen beweist nichts über ein Konto hier.** Kommt jemand über Google mit einer E-Mail-Adresse, die hier
  bekannt ist, muss er zuerst den Passkey dieses Kontos benutzen. Erst dann werden beide verbunden.
- **Wer neu über Google kommt, legt auch einen Passkey an**, damit niemand allein von Google abhängt.
- **Sitzungen enden**: nach 30 Minuten ohne Benutzung, in jedem Fall nach 8 Stunden. Ein Token gilt 5 Minuten.
- **Die beiden Container** laufen ohne Root, ohne besondere Rechte, auf einem schreibgeschützten Dateisystem, mit Grenzen für Speicher
  und Prozesse. Keycloak bietet einen einzigen Port, mit TLS. Die Datenbank hat auf Ihrem Computer keinen: Nur Keycloak erreicht sie,
  über TLS.
- **Die Verwaltung** ist nicht in der laufenden Tür. Der Betreiber öffnet sie an einem eigenen Schreibtisch, nur auf diesem
  Computer, solange die Tür zu ist ([INSTALL.md](INSTALL.md#der-schreibtisch-des-betreibers)). Kein Verwalter bleibt zurück.

## Was Google erfährt

Solange Googles Knopf nicht angegeben ist: nichts. Die Seiten laden nichts von anderen.

Benutzt jemand den Knopf, geht der Browser zu Google. Google erfährt dann, wer es ist, dass er sich an Ihrer Adresse anmeldet,
wann, und von welcher Internetadresse und mit welchem Browser. Diese Tür fragt Google nach zwei Dingen: wer angemeldet ist, als
eine Nummer von Google, und nach der E-Mail-Adresse. Nach Name und Bild fragt sie nicht, kämen sie
doch, bliebe nichts davon, und ein Token von Google behält sie nicht. Ob Sie das anbieten dürfen und was Sie den Menschen sagen müssen, hängt davon ab, wo
Sie sind; das müssen Sie herausfinden, bevor Sie Google angeben.

## Was es aufbewahrt

- Für jeden Menschen: die E-Mail-Adresse, die öffentliche Hälfte jedes Passkeys mit dem Namen, den er ihm gegeben hat, und die
  Sprache.
- 7 Tage lang: abgewiesene Anmeldungen, neue Konten und Änderungen an Schlüsseln, jeweils mit Zeit und Internetadresse. Es führt
  keine Liste, wer sich wann angemeldet hat. Auch Keycloaks eigenes Protokoll (`docker compose logs`) nennt abgewiesene Anmeldungen.

**Die E-Mail-Adresse wird nicht geprüft.** Es gibt hier keinen Mailserver, also kann jemand eine Adresse hinschreiben, die ihm
nicht gehört. Die Token sagen das (`email_verified` ist falsch). Eine Anwendung muss Menschen an `sub` erkennen, nie an der
E-Mail-Adresse.

## Wofür es nicht ist

- **Mehr als ein Computer oder viele Menschen.** Es gibt ein Keycloak und eine Datenbank, auf einem Computer. Steht dieser Computer,
  meldet sich nirgends jemand an, und stirbt seine Festplatte, sind alle Konten und alle Passkeys weg, bis auf Ihre eigene Kopie
  ([INSTALL.md](INSTALL.md#kopieren-erneuern-wegnehmen)). Nichts hier macht diese Kopie für Sie.
- **Ein verlorener einziger Schlüssel.** Wer das eine Gerät mit dem einen Passkey verliert, ist draußen, außer er hat einen zweiten
  Schlüssel, Google oder einen Wiederherstellungscode, oder Sie helfen
  ([INSTALL.md](INSTALL.md#jemand-hat-sein-gerät-verloren)).
- **Ein Computer, der nicht mehr Ihrer ist.** Wer den Computer beherrscht, auf dem es läuft, beherrscht jedes Konto.
- **Ein Mensch, der Gerät und PIN hergibt**, und ein Programm auf dem eigenen Gerät, das für ihn handelt.
- **Schutz vor Überflutung.** Stellen Sie etwas davor, das das kann.
- Eine Anmeldung mit einer Wallet gehört nicht dazu.

Kein unabhängiger Fachmensch hat das hier geprüft. Was die Tests zeigen, können Sie selbst nachprüfen.

## Die Dateien

| Datei | Was sie ist |
|---|---|
| `compose.yml` | wie es gestartet wird: die Tür, der Schreibtisch des Betreibers und die Datenbank |
| `.env.example` | alles, was Sie angeben können |
| `data/` | die Regeln der Datenbank: wer mit ihr sprechen darf, und ihr erster Start |
| `realm/door-realm.json` | Keycloaks Einstellungen: die Schritte einer Anmeldung, die Regeln für Passkeys, Zeiten, die erste Anwendung |
| `theme/` | Farben, Logo, Wörter und eine Vorlage auf Keycloaks eigener Anmeldeseite |
| `closed-box/` | ein kleines Programm, nur für [eine Tür, an die niemand klopfen kann](#eine-tür-an-die-niemand-klopfen-kann) |
| `test/` | die Tests |

Farben und Logo ändern Sie in `theme/login/resources/css/door.css`; die ersten Zeilen sagen, wie. Einen Satz ändern Sie in
`theme/login/messages/`. Danach `docker compose restart door`.

## Starten

[INSTALL.md](INSTALL.md) geht Schritt für Schritt.

## Selbst testen

```bash
node --test test/settings.test.mjs      # liest die Dateien; braucht Node 22 oder neuer, sonst nichts
```

Der echte Test startet den wirklichen Container und einen wirklichen Browser mit einem nachgebildeten Gerät für die Passkeys. Er meldet
Menschen an und versucht, was ein Dieb versuchen würde. Er braucht Docker, openssl und ein [Playwright](https://playwright.dev) von Ihnen
mit seinem Chromium; er holt selbst nichts.

```bash
DOOR_LIVE=1 DOOR_PLAYWRIGHT=/pfad/zu/node_modules/playwright node --test test/live.test.mjs
```

Alles, was er macht, heißt `door-test-1` oder `door-test-2`, und er räumt es danach weg. GitHub führt nur den ersten Test aus.
Kein Test meldet sich bei Google an: Das braucht ein Konto von Google.

Die Versionen folgen der semantischen Zählung. Eine Version ist veröffentlicht, wenn ihr signierter Tag `v<version>` in diesem
Repository steht. [CHANGELOG.md](../../CHANGELOG.md) (englisch) sagt, was jede bringt.

## Eine Tür, an die niemand klopfen kann

Eine Kuriosität, die auch nützt: Diese Tür startet auch in [ironflow-ogygia](https://github.com/dapp-it/ironflow-ogygia), einem
geschlossenen Kasten für Programme, denen Sie nicht trauen. Anmelden kann sich dort niemand, aber Sie können das Theme eines Fremden
ansehen, ohne ihm Ihren Computer zu geben. [in-a-closed-box.md](in-a-closed-box.md) zeigt, wie, und endet mit einer Challenge: Wie öffnet man eine Tür, die in
einer Sandbox eingeschlossen ist?

## Lizenz

Apache License 2.0. Der volle Text steht in [LICENSE](../../LICENSE), die Hinweise in [NOTICE](../../NOTICE). Keycloak (dieselbe Lizenz)
und PostgreSQL (eine eigene) sind das Werk anderer; Sie holen sie bei ihren Machern.

## Eine Schwachstelle melden

Bitte öffnen Sie für ein Sicherheitsproblem kein öffentliches Issue. Melden Sie es vertraulich, wie
[SECURITY.md](../../SECURITY.md) beschreibt.

## Mitmachen

Öffnen Sie einen Pull Request gegen `main`. `.github/CODEOWNERS` nennt, wer um die Durchsicht gebeten wird.
