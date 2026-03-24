# Chord PKI

## Start with Docker Compose

Start the cluster from the project root:

```bash
docker compose up --build
```

This starts the bootstrap node `node1` and the joining nodes `node2` to `node5`.

## Trigger threshold key generation

Open a second terminal and send `SIGUSR1` to the bootstrap service:

```bash
docker compose kill -s SIGUSR1 node1
```

This triggers:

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
