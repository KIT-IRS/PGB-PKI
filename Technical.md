# Technical Status

## Current Architecture

- The project implements a Chord-based PKI prototype with distributed threshold cryptography.
- The cryptographic stack currently uses **Ed25519 / Threshold-EdDSA**.
- Chord is used as the overlay and discovery structure.
- Key generation no longer depends on a central member registry.
- A keygen round is now prepared through a **directed ring-walk** over the current Chord successor chain.
- The Go codebase is now split by responsibility instead of keeping most logic in one gRPC file.

## Current Code Layout

- `grpc.go`: gRPC server bootstrap, transport routing, control-message dispatch and a few shared helpers.
- `epoch.go`: membership walk, epoch snapshot acknowledgement and DKG start orchestration.
- `signing_sessions.go`: threshold signing session lifecycle and signer subset coordination.
- `certificates.go`: root CA creation, CSR handling, certificate installation and enrollment flow.
- `cmd/experiments/...`: small local Concord experiments kept outside the main application path.

## Cluster Roles

- A node can create the initial ring and act as a **join seed** for other nodes.
- Any already joined node can trigger `start keygen`.
- The node that triggers the round becomes the **epoch coordinator** for that round.
- The epoch coordinator currently orchestrates:
  - membership snapshot finalization
  - DKG start
  - root CA signing
  - leaf certificate issuance
  - locked-state broadcast

## Membership and Epoch Preparation

- `SIGUSR1` can be sent to any running node.
- The initiating node starts a membership walk with a unique walk ID.
- The walk moves in one direction through the ring using the current Chord successor.
- Each node adds itself once to the membership list.
- When the token returns to the initiator, the initiator:
  - normalizes and sorts the membership snapshot
  - computes a membership hash
  - creates an epoch
  - distributes the snapshot for acknowledgement
- After all participants acknowledge the snapshot, the coordinator starts DKG.

## Distributed Key Generation

- DKG is executed by all nodes in the acknowledged epoch membership.
- The threshold is modeled as:
  - `requiredSigners = ceil(n / 2)`
  - `threshold = requiredSigners - 1`
- Every participant receives a local key share.
- The resulting public key is used as the CA public key.

## Root CA

- After DKG, the epoch coordinator starts the threshold-signing round for the root certificate.
- The root CA certificate is created from the threshold public key.
- The root certificate is self-issued and threshold-signed.
- The resulting certificate is stored as:
  - `/root/chord-root-ca.crt`
- The root CA is then distributed to all participants.

## LDevID Issuance

- Each node generates its own local Ed25519 key pair.
- Each node creates a CSR locally.
- After receiving the root CA, each node waits for a random delay between 1 and 5 seconds before requesting a certificate.
- CSR requests are sent to the **current epoch coordinator**, not to a fixed bootstrap node.
- Leaf certificates are threshold-signed by a subset of the epoch participants.
- The resulting files are stored in the container filesystem under `/root`:
  - `LDevID-node-<name>.crt`
  - `LDevID-node-<name>.key`

## Signing Session Policy

- Helper nodes currently process only **one active signing session at a time**.
- If a helper is busy, new signing attempts are rejected with `ResourceExhausted`.
- Requesting nodes retry later after a delay.
- This was chosen intentionally to fit constrained or embedded devices better.

## Locking

- Once all participants have received their leaf certificates, the epoch coordinator triggers the `locked` state.
- The locked-state message is propagated to all participants.
- Nodes log that they entered `locked`.

## What Already Works

- Docker-based startup of the Chord ring
- Join via a seed node
- Ring-walk based membership discovery for keygen
- Epoch snapshot acknowledgement before DKG
- Threshold DKG with all participants in the epoch
- Threshold-signed Ed25519 root CA generation
- Threshold-signed Ed25519 leaf certificate issuance
- Certificate distribution and storage inside containers
- External certificate verification with modern OpenSSL
- Single-session signing with retry on overload
- Keygen initiation from non-bootstrap nodes

## What Is No Longer Centralized

- There is no longer a central member registry for keygen preparation.
- Keygen is no longer tied to `node1`.
- PKI orchestration is no longer bound to a fixed bootstrap node.
- The active epoch coordinator is chosen dynamically by who initiates the round.

## What Is Still Centralized or Coordinator-Based

- New nodes still need a known seed node for joining the ring.
- Each epoch still has a single coordinator.
- Root CA and leaf issuance are still coordinator-orchestrated, even though signatures are threshold-generated.
- Locking is still coordinator-driven.
- The signer subset selection is currently deterministic and coordinator-chosen.

## Recently Cleaned Up

- Bootstrap-specific naming in the Go orchestration path was replaced with epoch/coordinator terminology.
- Certificate, epoch and signing logic were separated into dedicated Go files.
- Old ad-hoc `test/` programs were moved out of the normal build path into `cmd/experiments/`.
- The runtime behavior is still the same, but the code is now easier to evolve away from the old central-orchestrator structure.

## What Is Not Implemented Yet

- Real mTLS transport for the running Chord/gRPC traffic
- Full removal of leader/coordinator-style orchestration
- Dynamic resharing or reconfiguration for newly joined nodes after an epoch is active
- More advanced failure handling for interrupted membership walks or partially acknowledged epochs
- More distributed signer selection strategies such as rotation or randomized signer subsets

## Operational Notes

- Certificates and private keys are currently written into the container filesystem and are not persistent across container recreation unless volumes are added.
- The current implementation still uses unsecured gRPC for internal coordination traffic.
- The Chord overlay is used for membership discovery and ring structure, not as a complete replacement for epoch coordination logic.
