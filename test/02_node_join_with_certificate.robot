*** Settings ***
Library    ChordDockerLibrary.py    prometheus_url=http://localhost:9091

#Suite Setup       Start Ring
#Suite Teardown    Stop Ring

*** Test Cases ***
Node Joins With Certificate
    [Documentation]    Verifies that a node can join with a certificate after the ring is locked.
    Join Node With Certificate    node_name=node7    token_id=token-node7-001
    Wait Until Metric Matches    chord_node_ring_member{node="node7"}    1    timeout=60
    Wait Until Metric Matches    chord_node_ldevid_installed{node="node7"}    1    timeout=60
    Wait Until Metric Matches    chord_node_locked{node="node7"}    1    timeout=60

Prepare Staged Reshare On Node 1
    [Documentation]    Sends the HUP signal to stage the reshare process.
    Trigger Reshare    node1

Activate Reshare On Node 1
    [Documentation]    Sends the QUIT signal to execute the staged reshare.

    ${old_keyshare}=    Get Keyshare    node5

    Activate Reshare    node1

    Wait Until Keyshare Changes    node_name=node5    old_keyshare=${old_keyshare}    timeout=60
