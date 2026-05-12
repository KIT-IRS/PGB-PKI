# Committee Epoch Refactor Status

## Ziel

Der Refactor soll wiederholtes Resharing nach bereits erfolgter Activation strukturell sicher machen.

Das Kernproblem war:

- das aktive Committee war nur implizit über flache Runtime-Felder modelliert
- Party-Identitäten wurden über mehrere Reshare-Runden hinweg wiederverwendet
- das alte Committee wurde für Reshare teilweise aus ad hoc Runtime-Zustand rekonstruiert

Dadurch wurde der Pfad

`DKG -> Reshare -> Activate -> erneutes Reshare`

fragil und führte im beobachteten Fall zu einem Crash im `tss-lib`.

## Aktueller Stand

Der wesentliche Refactor ist inzwischen implementiert und in Demo-Läufen validiert.

Umgesetzt sind aktuell:

- ein explizites `activeCommittee` als lokale Sicht auf die aktive Committee-Generation
- generation-scoped `PartyID`s statt wiederverwendeter `reshare:new:<node>`-Identitäten
- Promotion eines vollständigen neuen Committee-Zustands bei Activation
- ein dezentraler `old-shareholder walk` vor Reshare
- `EpochID`-/`CommitteeHash`-Abgleich der alten Shareholder vor dem eigentlichen Kandidaten-Walk
- Warn-Logs für abweichende alte Shareholder-Reports

Praktisch bestätigt wurde bereits:

- initiales DKG mit aktivem Committee-Aufbau
- Reshare nach Admission von `node6`
- erneutes Reshare nach weiterer Admission von `node8`
- weiteres Reshare nach Admission von `node9`

Damit ist der ursprüngliche Mehrfach-Reshare-Fehlerpfad derzeit geschlossen.

## Problemursache im alten Stand

Vor dem Refactor wurde nach einer Activation effektiv nur Folgendes umgeschaltet:

- `saveData`
- `sortedParties`
- `participants`
- `threshold`

Das war für einen einzelnen Übergang noch tragfähig, aber nicht für wiederholtes Reshare.

Die wesentlichen strukturellen Schwächen waren:

- keine explizite Committee-Generation als First-Class-State
- keine saubere Trennung zwischen:
  - Node-Identität
  - Committee-Generation
  - alter/newer Rolle im Reshare
  - `tss-lib`-Party-Identität
- Rekonstruktion des alten Committees aus flachen Runtime-Feldern
- Wiederverwendung von Party-Identitäten über mehrere Generationen

Bei überlappenden Knoten führte das dazu, dass ein physischer Node in mehreren Generationen zu ähnlich modelliert wurde, obwohl `tss-lib` alte und neue Committee-Rollen über die Party-Identität auseinanderhalten muss.

## Aktuelles Modell

### Active Committee

Der aktive Zustand ist jetzt explizit als Committee-Objekt modelliert.

Aktuell enthält `committeeState`:

```go
type committeeState struct {
    EpochID         string
    PreviousEpochID string
    CommitteeHash   string
    Participants    []string
    Threshold       int
    PartyIDs        []*tss.PartyID
    SaveData        *eddsakeygen.LocalPartySaveData
}
```

Bedeutung:

- `EpochID` identifiziert die aktuelle Committee-Generation
- `PreviousEpochID` verknüpft die Generation mit ihrer Vorgängergeneration
- `CommitteeHash` ist ein stabiler Digest über die Committee-Metadaten
- `Participants` ist die aktive Membership
- `Threshold` ist der aktive Threshold
- `PartyIDs` sind die `tss-lib`-Identitäten genau dieser Generation
- `SaveData` ist der lokale Share für diese Generation oder `nil`, wenn der Knoten nicht mehr aktiver Shareholder ist

Wichtig:

- `activeCommittee` ist keine zentrale Wahrheit
- es ist die lokale, persistierbare Sicht eines Knotens auf die aktive Generation
- vor Reshare wird diese Sicht dezentral gegengeprüft

### Staged Committee

Gestagte Reshare-Ergebnisse werden weiterhin pro Session gehalten, jetzt aber mit Epochenbezug:

- `EpochID`
- `PreviousEpochID`
- `Participants`
- `Threshold`
- rollenbezogene gestagte Ergebnisse

Der nächste sinnvolle Schritt ist, daraus auch strukturell ein vollständiges `stagedCommitteeState` analog zum `activeCommittee` zu machen. Die heutige Struktur ist dafür schon vorbereitet, aber noch nicht vollständig vereinheitlicht.

## Party Identity Strategy

### Frühere Schwäche

Früher wurden neue Committee-PartyIDs aus einem wiederverwendeten Schema gebildet:

- `reshare:new:<node>`

Das war für eine einmalige Reshare-Runde ausreichend, aber nicht generationstauglich.

### Aktueller Zustand

PartyIDs sind jetzt generation-scoped.

Konzeptionell:

- `node1@epoch-...`
- `node6@reshare-...`
- `node8@reshare-...`

Technisch wird die Party-ID aus

- `epochID`
- `nodeID`

abgeleitet.

Das bedeutet:

- dieselbe physische Node kann über mehrere Committees hinweg bestehen bleiben
- ihre `tss-lib`-Identität ist in jeder Committee-Generation trotzdem neu

Damit werden alte und neue Rollen auch bei Overlap-Knoten sauber getrennt.

## Decentralized Reshare Preflight

Vor dem eigentlichen Kandidaten-Walk läuft jetzt ein separater `old-shareholder walk`.

Dieser Walk sammelt nur Knoten ein, die lokal einen aktiven Share halten und meldet:

- `EpochID`
- `PreviousEpochID`
- `CommitteeHash`
- `Participants`
- `Threshold`
- `HoldsShare`

Diese Reports werden gruppiert nach:

- `EpochID`
- `CommitteeHash`

Reshare darf nur weiterlaufen, wenn:

- genügend alte Shareholder dieselbe Generation bestätigen
- die Bestätigungsschwelle groß genug für das alte Committee ist
- die lokale aktive Generation des Starters zu dieser bestätigten Generation passt

Wenn einzelne Knoten abweichen, werden Warnungen geloggt:

- `event=old_shareholder_report_mismatch`

Wenn genügend konsistente Reports vorliegen, wird zusätzlich geloggt:

- `event=old_shareholder_generation_confirmed`

Das ist aktuell der Mechanismus, der den alten Committee-Zustand vor jedem Reshare dezentral bestätigt.

## Activation Semantics

Activation ist nicht mehr nur ein loses Umschalten einzelner Felder.

Aktuell passiert bei Activation:

1. gestagte Session laden
2. prüfen, dass `PreviousEpochID` zur lokal aktiven Generation passt
3. für Mitglieder des neuen Committees den gestagten Share übernehmen
4. ein neues `activeCommittee` aufbauen
5. alte flache Runtime-Felder aus `activeCommittee` ableiten

Das ist konzeptionell jetzt:

`promote new committee generation`

statt:

`copy a few resharing outputs into runtime memory`

## Was bereits validiert wurde

Die beobachteten Demo-Läufe belegen inzwischen:

1. Initiales DKG mit Committee-Aufbau funktioniert.
2. Post-Lock-Admission eines neuen Knotens funktioniert.
3. Reshare in ein erweitertes Committee funktioniert.
4. Activation des neuen Committees funktioniert.
5. Ein weiteres Reshare nach bereits erfolgter Activation funktioniert.
6. Mehrfache Erweiterung über aufeinanderfolgende Committee-Generationen funktioniert.

Konkret wurden erfolgreich beobachtet:

- Aufnahme von `node6`
- danach Reshare + Activation
- Aufnahme von `node8`
- danach erneutes Reshare + Activation
- Aufnahme von `node9`
- danach weiteres Reshare + Activation

Das ist die zentrale Bestätigung, dass der Refactor den ursprünglichen Fehlerfall tatsächlich adressiert.

## Beobachtete Restthemen

### 1. Timing bei frisch gejointen Kandidaten

In einem früheren Lauf war sichtbar, dass ein frisch post-lock gejointer Knoten nicht sofort im ersten Kandidaten-Walk auftauchte, obwohl Join und Admission bereits erfolgreich waren.

Das ist aktuell eher ein Timing-/Stabilization-Thema als ein Committee-Epoch-Problem.

Mögliche Ursachen:

- Join ist formal erfolgreich, aber der Knoten ist im Ring-Walk noch nicht rechtzeitig sichtbar
- Ringzustand und Kandidaten-Walk laufen zu dicht hintereinander

Hier ist noch sinnvoll:

- ein kleiner Readiness- oder Stabilization-Schritt vor Reshare
- oder ein expliziter Check, dass neue Ringmitglieder in einem Discovery-Walk sichtbar sind

### 2. Staged State ist noch nicht vollständig als vollwertiges Committee-Modell vereinheitlicht

`activeCommittee` ist bereits explizit modelliert.

`stagedCommittees` enthalten schon Epochenbezug, aber die Modellierung ist noch nicht so sauber abgeschlossen wie beim aktiven Committee.

### 3. Persistenz fehlt noch

Aktuell ist das Committee-Epoch-Modell noch vorwiegend Laufzeitzustand.

Für echte Robustheit bei Prozess- oder Container-Neustarts fehlt noch die Persistenz mindestens für:

- `activeCommittee`
- `stagedCommittees`
- ggf. Reshare-Preflight-/Session-Metadaten

## Auswirkungen abweichender oder veralteter Nodes

Ein Knoten, der in einer alten Epoche verbleibt, ist nicht automatisch schlimm. Entscheidend ist, ob er noch aktiver Shareholder sein soll.

Unkritisch:

- ein Knoten war im alten Committee, ist aber im neuen Committee bewusst nicht mehr enthalten
- nach Activation bleibt er lokal auf altem Zustand stehen, ist aber effektiv retired

Problematisch:

- ein Knoten sollte Teil des aktiven neuen Committees sein, hat aber Activation oder einen Folgeschritt verpasst
- dann gehört er logisch zum aktiven Committee, hält aber lokal noch alten Zustand

Auswirkungen:

- er darf nicht für das neue Committee signieren
- er darf nicht als alter Shareholder des neuen Committees gezählt werden
- es entsteht Split-Brain- oder Inkonsistenzrisiko, wenn man solche Knoten weiterhin als aktiv behandelt

In diesem Fall ist die saubere Heilung normalerweise:

- ein weiteres Reshare vom aktuell aktiven Committee

nicht einfach ein lokales “Nachziehen” des Knotens.

## Aktuelle Architekturentscheidung

Die derzeitige Architektur ist bewusst ein Mittelweg:

- dezentral genug, um die alte Generation vor Reshare nicht nur lokal zu erraten
- gleichzeitig einfach genug, um ohne vollständiges Konsensprotokoll praktikabel zu bleiben

Konkret:

- `activeCommittee` wird lokal gehalten
- der alte Committee-Zustand wird vor Reshare dezentral bestätigt
- der Kandidaten-Walk bleibt ein separater Discovery-Mechanismus
- Votes und Approval bleiben beim alten Shareholder-Set

Das ist kein vollständig byzantinischer Konsens, aber deutlich robuster und dezentraler als der alte Zustand.

## Nächste Schritte

Die sinnvollen nächsten Schritte sind:

1. Persistenz des Committee-Zustands ergänzen
2. `stagedCommittees` modellseitig an `activeCommittee` angleichen
3. Readiness/Stabilization vor Reshare verbessern
4. Logging um noch klarere Epochenfelder erweitern
5. den validierten Mehrfach-Reshare-Pfad als reproduzierbaren Integrationstest automatisieren

## Kurzfazit

Der Refactor ist nicht mehr nur eine Zielskizze, sondern in seinem Kern bereits umgesetzt.

Insbesondere sind jetzt strukturell gelöst:

- explizite Committee-Generationen
- generation-scoped PartyIDs
- Promotion eines vollständigen aktiven Committee-Zustands
- dezentral bestätigter alter Committee-Zustand vor Reshare

Die Demo-Läufe zeigen, dass wiederholtes Reshare nach bereits erfolgter Activation inzwischen funktioniert.

Die verbleibenden Aufgaben liegen jetzt eher in:

- Persistenz
- Verfeinerung des Laufzeitverhaltens
- weiterer Test- und Recovery-Härtung
