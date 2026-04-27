*** Settings ***
Library    ChordDockerLibrary.py    prometheus_url=http://localhost:9091

#Suite Setup       Start Ring
#Suite Teardown    Stop Ring

*** Test Cases ***
Node join mit Zertifikat
    [Documentation]    Prüft ob nach locked mit Zertifikat beigetreten werden kann
    Join Node With Certificate    node_name=node7    token_id=token-node7-001
    Wait Until Metric Matches    chord_node_ring_member{node="node6"}    1    timeout=60