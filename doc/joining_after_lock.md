# Joining After Lock

This document describes the current post-lock join flow implemented in the codebase and matches the behavior that is currently tested successfully.

## Goal

After the cluster enters `locked`, a new node must no longer join the Chord ring freely.
Instead, it must first prove possession of a valid enrollment certificate issued under the external `smartcard-root-ca`.
Only after a successful threshold-backed internal `LDevID` issuance may the node join the ring.

## How The Cluster Becomes Locked

The current implementation uses this rule:

- `SIGUSR1` starts a new epoch/keygen/certificate issuance round.
- After all participants in that epoch have received their internal `LDevID`, the coordinator locks the cluster automatically.
- `SIGUSR2` is a separate manual lock override and does not start key generation.

So the intended normal behavior is "automatic lock after successful issuance for the whole epoch".
The manual signal exists only as an explicit override.

## Current Flow

1. A candidate node starts with:
   - `USE_JOIN_CERT=true`
   - an externally issued enrollment certificate
   - the matching private key

2. Before attempting the normal Chord `Join(...)`, the node contacts an existing cluster node over gRPC.
   A normal free join is no longer accepted after `locked`.

3. The contacted entry node:
   - validates the enrollment certificate against `smartcard-root-ca`
   - creates a fresh challenge
   - sends the challenge back to the candidate

4. The candidate signs the challenge with the private key that matches the public key contained in the enrollment certificate.

5. The entry node verifies the returned challenge response and derives the candidate leaf identity inputs from the enrollment certificate:
   - subject / common name
   - device public key

6. The entry node forwards an authorization review request to the existing threshold participants.
   This is effectively a pre-issuance review for a new internal `LDevID`.

7. Each reviewing node independently checks:
   - certificate chain to `smartcard-root-ca`
   - certificate validity period
   - challenge/response validity
   - `token_id` availability
   - leaf public key matches enrollment certificate public key
   - leaf subject matches the enrollment certificate identity

8. If enough reviewers approve, the entry node starts the existing threshold signing path and issues a normal internal `LDevID` for the candidate.

9. The candidate receives:
   - the current cluster root CA
   - the newly issued `LDevID`

10. The candidate installs both locally and only then performs the normal Chord ring join.

11. If the candidate does not present enrollment materials after `locked`, the join is rejected before Chord membership is established.

## Important Properties

- The post-lock path reuses the existing threshold certificate issuance logic.
- The new node does not create its own CSR in this flow.
- The issued internal leaf certificate is derived from the externally verified enrollment identity.
- The threshold reviewers do not merely "vote on admission"; they authorize whether internal certificate issuance may proceed.
- The new node is still not a CA shareholder.
- This admission flow does not itself perform resharing or root-key reconfiguration.
- Committee reconfiguration remains a separate post-admission step.

## Free Join Policy

- Before `locked`: normal free join remains allowed.
- After `locked`: a normal join without enrollment materials is rejected by cluster policy.
- After `locked`: only the admission path with `USE_JOIN_CERT=true` is accepted.

## Current Test Outcome

The currently verified behavior is:

- `node6` with a valid enrollment certificate and matching private key:
  - completes post-lock admission
  - receives `chord-root-ca.crt`
  - receives `LDevID-node6.crt`
  - joins the Chord ring only afterwards

A separate negative test should still explicitly verify the post-lock rejection path for:

- a node started after `locked` without enrollment materials:
  - should be rejected by cluster policy
  - should not join the ring

## What This Flow Does Not Yet Do

- It does not make the new node a threshold key holder.
- It does not by itself add the new node to the active threshold committee.
- It does not persist consumed `token_id` values across a full restart.
- It does not yet use per-reviewer fresh challenges.
