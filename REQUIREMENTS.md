## Bootstrap (sichere Umgebung)

- Ein Container wird als `bootstrap node` gestartet (`node1` in `docker-compose.yml`).
- Weitere Container werden als `joining node` gestartet und erhalten die Adresse des Bootstrap-Knotens über `JOIN_ADDR`.
- Weitere Nodes können manuell ergänzt werden, sofern sie sich gegen den Bootstrap-Knoten oder einen bereits beigetretenen Knoten verbinden.
- Der Bootstrap-Knoten wird aktuell nur noch für das erste Joinen neuer Nodes sowie für die zentrale Zertifikatsausstellung und den Lock-Broadcast verwendet.
- Die frühere zentrale Mitgliedsregistrierung für den Keygen-Start ist entfernt.

## Keygen und Root-CA

- Ein Knoten `m` bekommt das Signal `start keygen`.
- Dieses Signal kann an jeden bereits beigetretenen Knoten gesendet werden.
- Daraufhin startet zunächst ein gerichteter Membership-Walk entlang der aktuellen Chord-Successor-Kette.
- Der initiierende Knoten sammelt damit einen Snapshot der aktuell sichtbaren Teilnehmer und bildet daraus eine Membership-Epoch für diese Keygen-Runde.
- Erst nachdem dieser Snapshot verteilt und bestätigt wurde, startet mit genau dieser Teilnehmermenge eine gemeinsame Threshold-Keygen-Prozedur.
- Die Schwelle wird auf `n/2` modelliert, also `requiredSigners = ceil(n/2)` und intern als `threshold = requiredSigners - 1` gesetzt.
- Die aktuelle Implementierung verwendet **Ed25519 / Threshold-EdDSA** für den gemeinsamen CA-Schlüssel.
- Daraus entsteht ein gemeinsamer Root-CA-Schlüssel: privat als Shares verteilt, öffentlich als aggregierter Public Key.
- Aus genau diesem Public Key wird das Root-Zertifikat `chord-root-ca.crt` erzeugt.
- Das Root-Zertifikat wird an alle Knoten verteilt und im Container-Dateisystem unter `/root/chord-root-ca.crt` abgelegt.

## LDevID-Ausstellung

- Jeder Knoten erzeugt lokal einen eigenen Ed25519-Schlüssel und einen CSR.
- Sobald ein Knoten das Root-Zertifikat besitzt, startet er nach einer zufälligen Wartezeit zwischen 1 und 5 Sekunden einen Zertifikatsrequest.
- Die Zertifikate werden per Threshold signiert.
- Pro Knoten wird dabei aktuell immer nur **eine** Signing-Session gleichzeitig verarbeitet.
- Ist ein Helferknoten bereits mit einer Signing-Session beschäftigt, lehnt er neue Signing-Anfragen ab; der anfragende Knoten versucht es später erneut.
- Das ausgestellte Leaf-Zertifikat wird als `LDevID-node-m.crt` gespeichert, der zugehörige private Schlüssel als `LDevID-node-m.key`.
- Beide Dateien liegen im Container-Dateisystem unter `/root`.

## Locking

- Ein Signal `lock_bootstrap` kann an einen Knoten gesendet werden und wird an alle anderen Knoten weitergereicht.
- Die Nodes loggen dann, dass sie in den Modus `locked` übergegangen sind.

## Offener Punkt

- Der echte Wechsel aller Transportkanäle auf mTLS ist **noch nicht implementiert**.
- Aktuell existieren Root-CA und LDevID-Zertifikate bereits korrekt und können validiert werden, aber der laufende Netzwerkverkehr wird noch nicht vollständig auf mTLS umgestellt.
- Die aktuelle Implementierung nutzt weiterhin ungesichertes gRPC für die Koordination von DKG, Threshold-Signing und Zertifikatsverteilung.
