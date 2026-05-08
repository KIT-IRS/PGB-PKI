# Chord PKI

## Run automated tests ...
From the project root, run
```bash
test/run_tests.sh
```
the script manages the rest :-)

## ... or start manually with Docker Compose

### Demo Fixtures

The repository intentionally contains reproducible demo certificates and private keys under `demo/`.
They exist only to demonstrate the post-lock admission flow locally and are not intended for real deployments.

#### Generate new demo certificates
Run the following command to generate a new node enrollment certificate. This checks if a smartcard-root-ca is present under `demo/smartcard-root-ca/`, if so, uses it for signing the enrollment certificate. If not, it generates new `smartcard-root-ca.crt` and `smartcard-root-private.key`:
```bash
./generate_enrollment_cert.sh <node-name>
```

Example for `node9`:
```bash
./generate_enrollment_cert.sh node9
```

Start the cluster from the project root:

```bash
docker compose up --build
```

This starts the initial ring creator `node1` and the joining nodes `node2` to `node5`.
It also starts `prometheus` and `grafana` for the demo monitoring stack.

## Monitoring Demo

Each node now exposes:

- `GET /healthz` on port `9090`
- `GET /status` on port `9090`
- `GET /metrics` on port `9090`

Prometheus scrapes the node metrics every 5 seconds and Grafana provisions a ready-to-use dashboard automatically.

Access the monitoring UI locally:

```text
Grafana:    http://localhost:3000/d/chord-pki-overview/chord-pki-overview
Prometheus: http://localhost:9091
```

Default Grafana login:

```text
admin / admin
```

Useful direct checks:

```bash
docker compose exec node1 wget -qO- http://127.0.0.1:9090/status
docker compose exec node1 wget -qO- http://127.0.0.1:9090/metrics
```

The dashboard focuses on:

- node reachability
- ring membership
- root CA and LDevID installation
- lock state
- committee size and threshold
- pending admission / resharing activity
- simple phase transitions such as `joined`, `keygen`, `enrolled`, `locked`, `admission`, `reshare`

## Add more nodes without editing `docker-compose.yml`

Additional nodes can be started manually in the same Docker network after the initial cluster is up.
This free join path is only available before the cluster enters `locked`.

Example for adding `node6`:

```bash
docker run -d \
  --name chord-pki-node6-1 \
  --network chord-pki_default \
  --network-alias node6 \
  -e NODE_NAME=node6 \
  -e BIND_ADDR=0.0.0.0:7946 \
  -e ADV_ADDR=node6:7946 \
  -e JOIN_ADDR=node1:7946 \
  chord-pki-node1
```

Example for adding `node7`:

```bash
docker run -d \
  --name chord-pki-node7-1 \
  --network chord-pki_default \
  --network-alias node7 \
  -e NODE_NAME=node7 \
  -e BIND_ADDR=0.0.0.0:7946 \
  -e ADV_ADDR=node7:7946 \
  -e JOIN_ADDR=node1:7946 \
  chord-pki-node1
```

Important:

- `NODE_NAME`, `--network-alias` and `ADV_ADDR` must describe the same node.
- `ADV_ADDR` must be reachable by the other containers in the `chord-pki_default` network.
- Do not reuse another node's `ADV_ADDR`. For example, `node7` must not advertise `node6:7946`.
- The `node6` and `node7` examples in this section are join examples, not negative tests for the post-lock admission policy.
- Wait until the ring has stabilized before triggering `SIGUSR1`, otherwise the membership walk may start from an incomplete view.
- Before the cluster is `locked`, `SIGUSR1` starts a new epoch/keygen round from the current membership snapshot.
- `SIGUSR2` does not start keygen; it sends a manual lock broadcast.

To inspect the manually added containers:

```bash
docker logs -f chord-pki-node6-1
docker logs -f chord-pki-node7-1
```

After the cluster is locked, a new device can no longer join freely.
It must first complete the post-lock admission flow with an externally issued enrollment certificate and matching private key.

Example for adding `node6` with admission materials:

```bash
docker run -d \
  --name chord-pki-node6-1 \
  --network chord-pki_default \
  --network-alias node6 \
  -e NODE_NAME=node6 \
  -e BIND_ADDR=0.0.0.0:7946 \
  -e ADV_ADDR=node6:7946 \
  -e JOIN_ADDR=node1:7946 \
  -e USE_JOIN_CERT=true \
  -e JOIN_CERT_PATH=/etc/chord-pki/join/enrollment.crt \
  -e JOIN_KEY_PATH=/etc/chord-pki/join/enrollment.key \
  -e JOIN_ENTRY_ADDR=node1:8046 \
  -e JOIN_IDENTITY=node6 \
  -e JOIN_TOKEN_ID=token-node6-001 \
  -v "$(pwd)/demo/join-materials/node6:/etc/chord-pki/join:ro" \
  chord-pki-node1
```

Expected files inside the mounted directory:

```text
demo/join-materials/node6/enrollment.crt
demo/join-materials/node6/enrollment.key
```

Behavior of this mode:

- the container contacts the entry node over gRPC before the normal Chord join
- it presents the enrollment certificate issued under `smartcard-root-ca`
- the entry node returns a fresh challenge
- the container signs that challenge with `enrollment.key`
- existing threshold nodes independently perform a pre-issuance review
- the entry node threshold-signs a normal internal `LDevID` if enough reviewers approve
- the candidate installs `chord-root-ca.crt` and `LDevID-<node>.crt`
- only after successful internal certificate installation does the normal `JOIN_ADDR` ring join continue

If a node is started with `USE_JOIN_CERT=true` before the cluster is `locked`, it still takes the normal open-join path.
The enrollment materials are only used when the cluster policy reports that post-lock admission is required.

If a node is started after `locked` without `USE_JOIN_CERT=true`, the cluster rejects the join before Chord membership is established.
That should be tested as a separate negative case after the lock has already been reached.

See also:

- [`doc/joining_after_lock.md`](/Users/malte/Documents/Thesis/IRS-Git/chord-pki/doc/joining_after_lock.md)
- [`doc/joining_after_lock.plantuml`](/Users/malte/Documents/Thesis/IRS-Git/chord-pki/doc/joining_after_lock.plantuml)

## Trigger threshold key generation

Open a second terminal and send `SIGUSR1` to one running node of your choice. For example:

```bash
docker compose kill -s SIGUSR1 node1
```

The initiating node becomes the epoch coordinator for that round.

This triggers:

- a successor-based membership walk through the Chord ring
- creation and acknowledgement of a stable participant snapshot
- distributed key generation
- threshold-signed root CA creation
- distribution of `chord-root-ca.crt`
- issuance of `LDevID-<node>.crt` certificates for all nodes
- automatic lock broadcast after all current epoch participants have received their `LDevID`

To follow the logs:

```bash
docker compose logs -f
```

Manual lock override:

```bash
docker compose kill -s SIGUSR2 node1
```

Notes:

- `SIGUSR1` starts a new round. It does not mean "just lock now".
- In the normal happy path, locking happens automatically after the cluster has finished issuing all `LDevID` certificates for the current epoch.
- `SIGUSR2` is only a manual override if you want to force the lock broadcast explicitly.

## Inspect generated certificates

The generated certificates and keys are stored inside each container under:

```text
/root
```

Check the container contents:

```bash
docker compose exec node1 ls -l /root
```

Copy certificates out of a container:

```bash
docker cp chord-pki-node1-1:/root/chord-root-ca.crt ./
docker cp chord-pki-node1-1:/root/LDevID-node1.crt ./
docker cp chord-pki-node1-1:/root/LDevID-node1.key ./
```

Quick verification test:

```bash
openssl verify -CAfile chord-root-ca.crt LDevID-node1.crt
```

## Smartcard Root CA

The image also carries a separate external trust anchor for post-lock enrollment verification.
The repository keeps the demo smartcard materials under `demo/` so the admission flow can be reproduced easily.

Place the PEM file at:

```text
demo/smartcard-root-ca/smartcard-root-ca.crt
```

During `docker build`, that directory is copied into the container at:

```text
/etc/chord-pki/smartcard-root-ca
```

This `smartcard-root-ca` is intentionally separate from the dynamically generated `chord-root-ca.crt`.
It is used to validate externally issued enrollment certificates for post-lock admission.
It does not replace or modify the dynamically generated cluster root CA used for internal `LDevID` issuance.

## Resharing After Lock

Once the cluster is locked, a newly admitted node can be added to the threshold committee via resharing.

The implemented flow is:

- post-lock admission of the new node with external enrollment materials
- ring-based resharing discovery over the current cluster
- candidate proof collection
- review and voting by the old shareholder committee
- preparation of an approved new target committee
- `tss-lib` resharing execution
- staged storage of the new key share set
- explicit activation of the staged key share set into the live committee state

Important:

- resharing with overlapping old/new committees now works
- overlap nodes run two local resharing actors:
  - `old` actor for the current shareholder role
  - `new` actor for the future shareholder role
- new-only nodes run only a `new` actor
- resharing output is staged first and can then be activated explicitly cluster-wide

Operationally, that means:

- the crypto-plane resharing protocol completes successfully
- each `new` actor receives a staged key share
- each `old` actor finishes without a staged key share for the local node, which is expected
- a later activation step switches `saveData`, `sortedParties`, `participants` and `threshold` to the reshared committee state
- retired old-only nodes drop their local active share during activation

For the current Docker demo setup:

- `SIGHUP` triggers resharing discovery
- `SIGQUIT` activates the newest staged resharing session

See also:

- [`doc/furtherSteps.md`](/Users/malte/Documents/Thesis/IRS-Git/chord-pki/doc/furtherSteps.md)
- [`doc/resharing_with_ldevid_review.plantuml`](/Users/malte/Documents/Thesis/IRS-Git/chord-pki/doc/resharing_with_ldevid_review.plantuml)

## Architecture Notes

- The current keygen start does not rely on a central member registry anymore. Instead, the initiating node discovers the participant set via a directed ring-walk over the current Chord successor chain.
- `SIGUSR1` is no longer tied to `node1`; any node can initiate a keygen round once the ring has stabilized.
- `SIGUSR2` is a separate manual lock trigger.
- Internal PKI orchestration is still epoch-coordinator-based for one round at a time.
- In the normal flow, the epoch coordinator locks the cluster automatically after all participants in the current epoch have received their `LDevID`.
- Threshold signing is intentionally limited to one active signing session per helper node. If a helper is busy, the requesting node waits and retries automatically.
- Helper selection for threshold signing is now randomized per session instead of always taking the same alphabetically earliest subset. This makes post-activation verification of newly added committee members more realistic.
- Resharing is now role-aware rather than node-centric. A physical node may host both an `old` and a `new` resharing actor in the same session.
- The control plane distributes explicit old/new committee descriptors so even new-only nodes can resolve old-committee sender identities correctly.
- Resharing transport is routed by actor role and explicit recipients, which is necessary for overlap nodes and local self-delivery between `old` and `new`.
- Completed resharing output is staged first and then promoted into the live signing state by an explicit activation step.

## Code Structure

- [`grpc.go`](/Users/malte/Documents/Thesis/IRS-Git/chord-pki/grpc.go) contains the gRPC server shell, message routing and a few shared state helpers.
- [`epoch.go`](/Users/malte/Documents/Thesis/IRS-Git/chord-pki/epoch.go) contains membership walk, epoch preparation and DKG start coordination.
- [`signing_sessions.go`](/Users/malte/Documents/Thesis/IRS-Git/chord-pki/signing_sessions.go) contains threshold signing session orchestration.
- [`certificates.go`](/Users/malte/Documents/Thesis/IRS-Git/chord-pki/certificates.go) contains root/leaf certificate handling and enrollment logic.
- [`resharing.go`](/Users/malte/Documents/Thesis/IRS-Git/chord-pki/resharing.go) contains resharing discovery, candidate review, committee approval and session preparation.
- [`resharing_party.go`](/Users/malte/Documents/Thesis/IRS-Git/chord-pki/resharing_party.go) contains role-aware `tss-lib` resharing actor startup, message emission and staged resharing output handling.
- [`cmd/experiments/chord-bootstrap/main.go`](/Users/malte/Documents/Thesis/IRS-Git/chord-pki/cmd/experiments/chord-bootstrap/main.go) and [`cmd/experiments/chord-node/main.go`](/Users/malte/Documents/Thesis/IRS-Git/chord-pki/cmd/experiments/chord-node/main.go) are legacy local Chord experiments and not part of the main Docker flow.

## Current Limits

- The running demo still uses unsecured gRPC for internal coordination traffic. Real mTLS transport is not implemented yet.
- Coordinator-style orchestration still exists per epoch even though key generation and signing are threshold-based.
- Membership walk, epoch acknowledgement and activation handling are still optimized for the happy-path demo and could use stronger recovery semantics.
- Post-lock admission works, but consumed `token_id` state is currently not persisted across a full restart.
- Staged resharing output is currently held in runtime memory and is not yet restart-safe.

## Operational Notes

- Certificates and private keys are written into the container filesystem under `/root` and are lost when containers are recreated unless explicit volumes are added.
- The main supported runtime path is the Go Docker flow from this README.
