# Chord PKI

## Start with Docker Compose

Start the cluster from the project root:

```bash
docker compose up --build
```

This starts the initial ring creator `node1` and the joining nodes `node2` to `node5`.

## Add more nodes without editing `docker-compose.yml`

Additional nodes can be started manually in the same Docker network after the initial cluster is up.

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
- Wait until the ring has stabilized before triggering `SIGUSR1`, otherwise the membership walk may start from an incomplete view.

To inspect the manually added containers:

```bash
docker logs -f chord-pki-node6-1
docker logs -f chord-pki-node7-1
```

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

To follow the logs:

```bash
docker compose logs -f
```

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

## Architecture Notes

- The current keygen start does not rely on a central member registry anymore. Instead, the initiating node discovers the participant set via a directed ring-walk over the current Chord successor chain.
- `SIGUSR1` is no longer tied to `node1`; any node can initiate a keygen round once the ring has stabilized.
- Internal PKI orchestration is still epoch-coordinator-based for one round at a time.
- Threshold signing is intentionally limited to one active signing session per helper node. If a helper is busy, the requesting node waits and retries automatically.

## Code Structure

- [`grpc.go`](/Users/malte/Documents/Thesis/IRS-Git/chord-pki/grpc.go) contains the gRPC server shell, message routing and a few shared state helpers.
- [`epoch.go`](/Users/malte/Documents/Thesis/IRS-Git/chord-pki/epoch.go) contains membership walk, epoch preparation and DKG start coordination.
- [`signing_sessions.go`](/Users/malte/Documents/Thesis/IRS-Git/chord-pki/signing_sessions.go) contains threshold signing session orchestration.
- [`certificates.go`](/Users/malte/Documents/Thesis/IRS-Git/chord-pki/certificates.go) contains root/leaf certificate handling and enrollment logic.
- [`cmd/experiments/chord-bootstrap/main.go`](/Users/malte/Documents/Thesis/IRS-Git/chord-pki/cmd/experiments/chord-bootstrap/main.go) and [`cmd/experiments/chord-node/main.go`](/Users/malte/Documents/Thesis/IRS-Git/chord-pki/cmd/experiments/chord-node/main.go) are legacy local Chord experiments and not part of the main Docker flow.
