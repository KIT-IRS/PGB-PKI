# Chord PKI

"PGB-PKI: A Module-Internal Decentralized PKI for
Modular Automation" proposes a PGB-PKI concept for decentralized certificate management inside a Production Gray Box (PGB).
This repository contains a prototypical Go implementation of that concept.

The prototype does not run on real automation devices. Instead, it models PGB-internal participants as Docker containers that form a Chord overlay, perform threshold-based root CA creation and signing, issue internal `LDevID` certificates, lock the cluster after bootstrapping, and admit additional nodes through a separate enrollment trust anchor.

The main supported execution path is the local Docker demo with Robot Framework tests.

## Requirements

- Docker (with Docker Compose)
- Python 3 with `venv`
- OpenSSL for generating demo enrollment certificates
- Bash-compatible shell for the test and helper scripts

The Go application is built inside the Docker image. A local Go installation is not required for the normal demo flow.

## Quick Start

Run:

```bash
test/run_tests.sh
```

The script runs the full demo flow:

1. creates a Python environment in `robotframework/` if needed
2. installs test dependencies from `test/requirements.txt`
3. builds and starts the Docker Compose cluster
4. generates demo enrollment material for `node7`
5. runs `test/01_ring_startup.robot` first
6. runs `test/02_node_join_with_certificate.robot` afterwards
7. cleans up the Compose environment and manually started test nodes

The generated reports and logs of the Robot Framework are stored under `test/out/`.
Each run gets timestamped output directories.

## What The Demo Tests

The Robot tests cover the current happy path.

`test/01_ring_startup.robot` verifies that:

- `node1` to `node5` join the initial ring
- `node6` can still join without a certificate before the cluster is locked
- Signal `SIGUSR1` starts key generation, root CA creation, and LDevID issuance
- all participants receive an internal `LDevID`
- the cluster automatically enters the `locked` state afterwards

`test/02_node_join_with_certificate.robot` verifies that:

- `node7` can join after lock only through admission with an enrollment certificate
- `node7` receives the internal root CA and its own `LDevID`
- resharing can be prepared
- the staged resharing result can be activated
- an existing shareholder receives a new key share afterwards

## Conceptual Flow

The demo follows three phases:

1. `node1` creates the Chord ring and the initial nodes join while the cluster is still open.
2. A `SIGUSR1` trigger starts distributed key generation, creates the internal root CA, and issues `LDevID` certificates for the current participants.
3. The cluster locks after bootstrapping. Further nodes must use the certificate-based admission flow; becoming a threshold shareholder additionally requires resharing.

## Manual Demo

Start the chord ring:

```bash
docker compose up --build
```
A chord ring (cluster) containing 5 nodes is created.
To monitor open the Grafana dashboard: http://localhost:3000/d/chord-pki-overview/chord-pki-overview
(see section "Monitoring" below)

Before the cluster is locked, an additional node can be started without enrollment material:

```bash
docker run -d \
  --name chord-pki-node6-1 \
  --network chord-pki_default \
  --network-alias node6 \
  --network-alias chord-ring-node \
  -e NODE_NAME=node6 \
  -e BIND_ADDR=0.0.0.0:7946 \
  -e ADV_ADDR=node6:7946 \
  -e JOIN_ADDR=node1:7946 \
  chord-pki-node1
```



Start key generation and internal certificate issuance:

```bash
docker compose kill -s SIGUSR1 node1
```

The cluster locks automatically after all current participants have received their `LDevID`.

### Add A Node After Lock

After the cluster is locked, enrollment material must exist for the new node.
The demo script creates a local smartcard/enrollment root CA if none exists yet and signs an enrollment certificate with it:

```bash
scripts/generate_enrollment_cert.sh node7
```

The generated files are:

```text
demo/join-materials/node7/enrollment.crt
demo/join-materials/node7/enrollment.key
```

Post-lock join with certificate:

```bash
docker run -d \
  --name chord-pki-node7-1 \
  --network chord-pki_default \
  --network-alias node7 \
  --network-alias chord-ring-node \
  -e NODE_NAME=node7 \
  -e BIND_ADDR=0.0.0.0:7946 \
  -e ADV_ADDR=node7:7946 \
  -e JOIN_ADDR=node1:7946 \
  -e USE_JOIN_CERT=true \
  -e JOIN_CERT_PATH=/etc/chord-pki/join/enrollment.crt \
  -e JOIN_KEY_PATH=/etc/chord-pki/join/enrollment.key \
  -e JOIN_ENTRY_ADDR=node1:8046 \
  -e JOIN_IDENTITY=node7 \
  -e JOIN_TOKEN_ID=token-node7-001 \
  -v "$(pwd)/demo/join-materials/node7:/etc/chord-pki/join:ro" \
  chord-pki-node1
```

In this mode, the candidate contacts a node, presents the enrollment certificate, signs a challenge with the matching private key, and receives an internal `LDevID` only after successful review.
Only then does the normal ring join continue.

Prepare resharing and then activate it:

```bash
docker kill -s HUP chord-pki-node1-1
docker kill -s QUIT chord-pki-node1-1
```

Stop the environment and remove volumes:

```bash
docker compose down -v
```

## Monitoring

Each node exposes the following endpoints on port `9090`:

- `GET /healthz`
- `GET /status`
- `GET /metrics`

Prometheus and Grafana are started by Docker Compose.

```text
Grafana:    http://localhost:3000/d/chord-pki-overview/chord-pki-overview
Prometheus: http://localhost:9091
```

Useful direct checks:

```bash
docker compose exec node1 wget -qO- http://127.0.0.1:9090/status
docker compose exec node1 wget -qO- http://127.0.0.1:9090/metrics
```

Important metrics for tests and debugging include:

- `chord_node_ring_member`
- `chord_node_ldevid_installed`
- `chord_node_locked`
- `chord_node_info`

## Inspect Certificates

Internal certificates and keys are stored inside each container under `/root`.

```bash
docker compose exec node1 ls -l /root
```

Copy certificates to the host:

```bash
docker cp chord-pki-node1-1:/root/chord-root-ca.crt ./
docker cp chord-pki-node1-1:/root/LDevID-node1.crt ./
docker cp chord-pki-node1-1:/root/LDevID-node1.key ./
```

Quick verification:

```bash
openssl verify -CAfile chord-root-ca.crt LDevID-node1.crt
```

## Signals

| Signal | Meaning |
| --- | --- |
| `SIGUSR1` | starts a new epoch/keygen/certificate issuance round |
| `SIGUSR2` | sends a manual lock broadcast |
| `SIGHUP` | starts resharing discovery and preparation |
| `SIGQUIT` | activates the latest staged resharing session |

`SIGUSR1` is not tied to `node1`. Any running node can start a round once the ring has stabilized.


## Operational Notes

- Demo certificates and private keys under `demo/` are intentionally versioned test fixtures and are not meant for production use.
- The external `smartcard-root-ca` is used only for enrollment verification during post-lock joins. The internal `chord-root-ca.crt` is generated dynamically by the cluster.
- Let the ring stabilize briefly before `SIGUSR1` and before resharing so discovery walks can see all expected nodes.
- Prometheus discovers nodes through the Docker network alias `chord-ring-node`. Manually started nodes should set this alias if they should appear in the dashboard and Robot metrics.

## Limitations

- Internal gRPC communication is still unencrypted in the demo.
- Recovery semantics for interrupted walks, keygen rounds, admission flows, and activations are still optimized for the demo happy path.
- Container state is temporary. Without explicit volumes, certificates, key shares, and staged resharing data are lost when containers are recreated.
- Negative tests for rejecting a post-lock join without enrollment material are documented, but not yet implemented as a dedicated Robot Framework testcase.
