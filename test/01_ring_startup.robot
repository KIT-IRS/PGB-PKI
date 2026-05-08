*** Settings ***
Library    ChordDockerLibrary.py    prometheus_url=http://localhost:9091

#Suite Setup       Start Ring
#Suite Teardown    Stop Ring

*** Test Cases ***
Alle Nodes treten dem Ring bei
    [Documentation]    Prüft ob alle Nodes dem Ring beigetreten sind

    Wait Until Metric Matches    chord_node_ring_member{node="node1"}    1    timeout=20
    Wait Until Metric Matches    chord_node_ring_member{node="node2"}    1    timeout=20
    Wait Until Metric Matches    chord_node_ring_member{node="node3"}    1    timeout=20
    Wait Until Metric Matches    chord_node_ring_member{node="node4"}    1    timeout=20
    Wait Until Metric Matches    chord_node_ring_member{node="node5"}    1    timeout=20

Node join ohne Zertifikat
    [Documentation]    Prüft ob ein neuer Node ohne Zertifikat beitreten kann

    Join Node Without Certificate    node6
    Wait Until Metric Matches    chord_node_ring_member{node="node6"}    1    timeout=60

Keygen sollte auf allen Nodes erfolgreich sein
    [Documentation]    Prüft ob Keygen gestartet wird und die LDevIDs generiert werden.

    Trigger Keygen    chord-pki-node1-1

    Wait Until Metric Matches    chord_node_ldevid_installed{node="node1"}    1    timeout=60
    Wait Until Metric Matches    chord_node_ldevid_installed{node="node2"}    1    timeout=60
    Wait Until Metric Matches    chord_node_ldevid_installed{node="node3"}    1    timeout=60
    Wait Until Metric Matches    chord_node_ldevid_installed{node="node4"}    1    timeout=60
    Wait Until Metric Matches    chord_node_ldevid_installed{node="node5"}    1    timeout=60
    Wait Until Metric Matches    chord_node_ldevid_installed{node="node6"}    1    timeout=60

Nach Keygen sollten Nodes locked sein
    [Documentation]    Prüft ob alle Nodes in den locked state gehen

    Wait Until Metric Matches    chord_node_locked{node="node1"}    1    timeout=30
    Wait Until Metric Matches    chord_node_locked{node="node2"}    1    timeout=30
    Wait Until Metric Matches    chord_node_locked{node="node3"}    1    timeout=30
    Wait Until Metric Matches    chord_node_locked{node="node4"}    1    timeout=30
    Wait Until Metric Matches    chord_node_locked{node="node5"}    1    timeout=30
    Wait Until Metric Matches    chord_node_locked{node="node6"}    1    timeout=30