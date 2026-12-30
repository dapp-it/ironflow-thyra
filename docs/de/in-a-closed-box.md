# Eine Tür, an die niemand klopfen kann

**English:** [in-a-closed-box.md](../in-a-closed-box.md)

## Die Kuriosität

Ogygia ist die Insel, auf der Kalypso den Odysseus [sieben Jahre](https://en.wikisource.org/wiki/The_Odyssey_%28Butler%29/Book_VII) festhielt, und Thyra ist griechisch für Tür. Das hier ist also
eine Tür auf einer Insel, die niemand verlässt.

Eine Tür ist dazu da, dass Menschen zu ihr kommen. Wir haben diese in einen Kasten ohne Eingang gestellt, und sie ging trotzdem
auf: Keycloak startete, machte seine Anmeldeseite und antwortete dem, der mit ihm darin war. Auf demselben Computer, außerhalb des
Kastens, war dieselbe Adresse tot. Eine Tür mit Pförtner, Klingel und Namensschild, und nirgends jemand, der läuten könnte.
Können Sie das ändern? Das ist [die Challenge](#die-challenge).

Der Kasten ist [ironflow-ogygia](https://github.com/dapp-it/ironflow-ogygia), ein geschlossener Kasten für Programme, denen Sie nicht trauen.

**Was nicht geht, bevor Sie es versuchen:** Der Kasten hat kein Netz, nur ein leeres eigenes. An einer Tür darin kann sich also
niemand anmelden, und niemand kann einen Passkey anlegen oder benutzen. Auch Docker läuft darin nicht; es ist also Keycloak allein, ohne
die Container aus [INSTALL.md](INSTALL.md). Um Menschen einzulassen, folgen Sie jener Seite und vergessen diese.

## Wozu es gut ist

Jemand gibt Ihnen ein Theme für Keycloak oder eine Erweiterung. Beides sind Programme: Die Vorlagen eines Themes laufen in Keycloak, und eine
Erweiterung darf alles, was Keycloak darf. Im Kasten sehen Sie, ob es startet und welche Seite es macht, während es von Ihren
Dateien nur die unten genannten sieht und niemanden erreicht.

Wir haben es mit einer eigenen Erweiterung versucht, die in den Home-Ordner schaut und eine Adresse draußen anruft. Sie fand keinen
Home-Ordner, und der Anruf endete mit „Network is unreachable“.

## Was Sie brauchen

- Linux und Node.js 22 oder neuer.
- [ironflow-ogygia](https://github.com/dapp-it/ironflow-ogygia), eingerichtet, wie dessen INSTALL.md es sagt. Versucht haben wir die Version
  2.2.3, die vorher auf `main` lag, und 3.0.0, die jetzt dort liegt.
- Keycloak 26.8.4 als Ordner, von [seinen Machern](https://www.keycloak.org/downloads), ausgepackt. Wir haben den Ordner aus dem
  Container-Image genommen, das `compose.yml` nennt.
- Java 21 oder 25 als Ordner, zum Beispiel von [Adoptium](https://adoptium.net). Versucht haben wir das Java 21 jenes Images und GraalVM 25.

Nichts hier holt sie für Sie. Der Kasten bekommt 1 GB Speicher, zwei Prozessoren, 1 GB Platte und vier Minuten; es dauerte etwa eine Minute.

## So geht es

Im Ordner dieses Repositorys, als gewöhnlicher Benutzer. Schreiben Sie Ihre eigenen Ordner in den ersten Befehl:

```bash
export OGYGIA=/pfad/zu/ironflow-ogygia KEYCLOAK=/pfad/zu/keycloak-26.8.4 JAVA_HOME=/pfad/zu/java
```

```bash
systemd-run --user --scope -p Delegate=yes --quiet -- node "$OGYGIA/box/delegated.mjs" \
  node closed-box/knock.mjs ../try
```

Die erste Zeile gibt Ihrem Benutzer eine Control Group, in der der Kasten seine Grenzen setzt; es ist die, die ogygias eigene Seite nennt. Auf
unserem Computer hatte der Benutzer schon eine solche Gruppe, also haben wir nur die zweite Zeile ausgeführt und die erste nicht versucht.

Es legt den Ordner `../try` an, den es noch nicht geben darf, und druckt drei Zeilen, jedes Mal mit einer anderen Nummer für den Port:

```text
from inside:  "https://localhost:36459 answers 200, a page called: Sign in to A door nobody can knock on"
from outside: https://localhost:36459 ECONNREFUSED
the step:     code 0, {"timedOut":false,"wallMs":70124,"cpuMs":130199,"peakRssKb":816680}
```

Die erste Zeile hat der Bewohner des Kastens aufgeschrieben; glauben Sie ihr so weit, wie Sie dem Programm glauben. Die zweite ist das Wort
Ihres eigenen Computers: Während die Tür drinnen offen stand, hörte draußen an dieser Adresse niemand zu.

Sehen Sie sich das Hinterlassene mit ogygias Leser an und nicht mit `cat`, denn es ist die Datei eines Fremden. Öffnen Sie die Seite nicht in
Ihrem Browser: Dort wäre sie außerhalb des Kastens.

```bash
node "$OGYGIA/box/result.mjs" ../try/out sign-in.html | less
node "$OGYGIA/box/result.mjs" ../try/out keycloak.log | less
```

## Das Theme oder die Erweiterung eines Fremden

**Ein Theme** ist ein Ordner, in dem `login/` liegt. Nennen Sie ihn als zweiten Ordner, und er tritt an die Stelle von unserem:

```bash
systemd-run --user --scope -p Delegate=yes --quiet -- node "$OGYGIA/box/delegated.mjs" \
  node closed-box/knock.mjs ../try-theme ../strangers-theme
```

**Eine Erweiterung** ist ein `.jar`. Machen Sie eine Kopie des Keycloak-Ordners, legen Sie die Datei in `providers/` der Kopie, und nennen
Sie die Kopie in `KEYCLOAK`. Starten Sie diese Kopie nie außerhalb des Kastens.

## Wie es gemacht ist

`closed-box/knock.mjs` ist das ganze Programm. Es sagt dem Kasten, was Keycloak lesen darf: die Ordner von Keycloak und Java, Node.js, die
Programme des Systems, das Theme und `realm/`. Im Kasten kopiert es Keycloak in den eigenen temporären Ordner des Schritts und startet es
dort, mit einer kleinen Datenbank in einer Datei. Die Seite wird über TLS geholt, mit einem Schlüssel, der im Kasten entsteht und einen Tag gilt.
Ein Verwalter wird nicht angelegt. Endet der Schritt, sind die Kopie, die Datenbank und der Schlüssel weg, und `out/` bleibt.

## Die Challenge

**Wie öffnet man eine Tür, die in einer Sandbox eingeschlossen ist?** Drei Stufen, jede schwerer als die davor:

1. **Die Tür lebt.** Starten Sie sie im Kasten und bringen Sie den Beweis heraus: ihre Anmeldeseite, gelesen mit ogygias Leser. Der Weg
   steht unter [So geht es](#so-geht-es).
2. **Es ist Ihre Tür.** Geben Sie ihr ein eigenes Theme und bringen Sie auch diese Seite heraus. Wie, sagt der Teil weiter oben.
3. **Jemand klopft.** Ein Mensch draußen meldet sich an der Tür darin an, und für alles andere bleibt der Kasten zu. Dafür haben wir selbst
   keine fertige Lösung.

Ein Loch in der Wand zählt nicht, und ein Kasten mit eingeschaltetem Netz auch nicht: Dann ist er kein geschlossener Kasten mehr. Gesucht
ist eine Öffnung, von der der Kasten selbst weiß und über die er entscheidet: wer klopfen darf, was hindurch darf und wie lange.

Zwei Regeln:

- Spielen Sie nur auf dem eigenen Computer, mit einem Kasten, den Sie selbst gestartet haben.
- Wenn Sie wirklich einen Weg aus dem Kasten finden, haben Sie etwas Wichtigeres gefunden als eine Lösung. Melden Sie es vertraulich, wie
  ogygias [SECURITY.md](https://github.com/dapp-it/ironflow-ogygia/blob/main/SECURITY.md) es sagt, und nicht in einem öffentlichen Issue. Für einen Fehler in der Tür
  sagt die [SECURITY.md](../../SECURITY.md) dieses Repositorys dasselbe.

Eine Idee zu Stufe 3 ist als Issue in diesem Repository willkommen, auch eine halb fertige.

## Was es nicht zeigt

- **Dass ein Theme oder eine Erweiterung harmlos ist.** Es zeigt, was sie in einer Minute in einem Kasten getan hat. Sie kann warten oder
  sich dort besser benehmen, wo sie niemanden erreicht.
- **Die Tür, wie Sie sie betreiben würden.** Die hat PostgreSQL, Container, eigene Grenzen und Menschen. `test/live.test.mjs` prüft sie.
- **Wie eine Seite aussieht.** Sie bekommen ihren Text. Der Kasten hat kein Fenster.
- **Dass der Kasten hält.** Wir haben seine Wand `closed` benutzt, nicht die stärkere mit gVisor. Seine eigene Seite sagt, [wovor er nicht schützt](https://github.com/dapp-it/ironflow-ogygia/blob/main/docs/de/README.md).
