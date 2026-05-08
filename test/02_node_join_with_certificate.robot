*** Settings ***
Library    ChordDockerLibrary.py    prometheus_url=http://localhost:9091

#Suite Setup       Start Ring
#Suite Teardown    Stop Ring

*** Test Cases ***
Node join mit Zertifikat
    [Documentation]    Prüft ob nach locked mit Zertifikat beigetreten werden kann
    Join Node With Certificate    node_name=node7    token_id=token-node7-001
    Wait Until Metric Matches    chord_node_ring_member{node="node7"}    1    timeout=60
    Wait Until Metric Matches    chord_node_ldevid_installed{node="node7"}    1    timeout=60
    Wait Until Metric Matches    chord_node_locked{node="node7"}    1    timeout=60

Staged Reshare Auf Node 1 Vorbereiten
    [Documentation]    Sendet das HUP-Signal, um den Reshare-Prozess zu stagen.
    Trigger Reshare    node1

Reshare Auf Node 1 Aktivieren
    [Documentation]    Sendet das QUIT-Signal, um das gestagte Reshare auszuführen.

    ${old_keyshare}=    Get Keyshare    node5

    Activate Reshare    node1

    Wait Until Keyshare Changes    node_name=node5    old_keyshare=${old_keyshare}    timeout=60