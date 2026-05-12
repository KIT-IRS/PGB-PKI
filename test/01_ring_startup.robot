*** Settings ***
Library    ChordDockerLibrary.py    prometheus_url=http://localhost:9091

#Suite Setup       Start Ring
#Suite Teardown    Stop Ring

*** Test Cases ***
All Nodes Join The Ring
    [Documentation]    Verifies that all 5 nodes have joined the ring.

    Wait Until Metric Matches    chord_node_ring_member{node="node1"}    1    timeout=20
    Wait Until Metric Matches    chord_node_ring_member{node="node2"}    1    timeout=20
    Wait Until Metric Matches    chord_node_ring_member{node="node3"}    1    timeout=20
    Wait Until Metric Matches    chord_node_ring_member{node="node4"}    1    timeout=20
    Wait Until Metric Matches    chord_node_ring_member{node="node5"}    1    timeout=20

Node Joins Without Certificate
    [Documentation]    Verifies that a new node can join without a certificate.

    Join Node Without Certificate    node6
    Wait Until Metric Matches    chord_node_ring_member{node="node6"}    1    timeout=60

Keygen Should Succeed On All Nodes
    [Documentation]    Verifies that key generation starts and LDevIDs are generated.

    Trigger Keygen    chord-pki-node1-1

    Wait Until Metric Matches    chord_node_ldevid_installed{node="node1"}    1    timeout=60
    Wait Until Metric Matches    chord_node_ldevid_installed{node="node2"}    1    timeout=60
    Wait Until Metric Matches    chord_node_ldevid_installed{node="node3"}    1    timeout=60
    Wait Until Metric Matches    chord_node_ldevid_installed{node="node4"}    1    timeout=60
    Wait Until Metric Matches    chord_node_ldevid_installed{node="node5"}    1    timeout=60
    Wait Until Metric Matches    chord_node_ldevid_installed{node="node6"}    1    timeout=60

Nodes Should Be Locked After Keygen
    [Documentation]    Verifies that all nodes enter the locked state.

    Wait Until Metric Matches    chord_node_locked{node="node1"}    1    timeout=30
    Wait Until Metric Matches    chord_node_locked{node="node2"}    1    timeout=30
    Wait Until Metric Matches    chord_node_locked{node="node3"}    1    timeout=30
    Wait Until Metric Matches    chord_node_locked{node="node4"}    1    timeout=30
    Wait Until Metric Matches    chord_node_locked{node="node5"}    1    timeout=30
    Wait Until Metric Matches    chord_node_locked{node="node6"}    1    timeout=30
