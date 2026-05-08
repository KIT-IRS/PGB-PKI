#!/bin/bash

# ==========================================
# Enrollment PKI - Device Cert Generator (Ed25519)
# ==========================================

if [ -z "$1" ]; then
    echo "Usage: $0 <Device-Name>"
    echo "Example: $0 node1"
    exit 1
fi

DEVICE_NAME=$1

# File structure
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BASE_DIR="$REPO_ROOT/demo"

CA_DIR="$BASE_DIR/smartcard-root-ca"
DEVICE_DIR="$BASE_DIR/join-materials/$DEVICE_NAME"

mkdir -p "$CA_DIR"
mkdir -p "$DEVICE_DIR"

CA_KEY="$CA_DIR/smartcard-root-private.key"
CA_CRT="$CA_DIR/smartcard-root-ca.crt"

DEVICE_KEY="$DEVICE_DIR/enrollment.key"
DEVICE_CSR="$DEVICE_DIR/enrollment.csr"
DEVICE_CRT="$DEVICE_DIR/enrollment.crt"
EXT_FILE="$DEVICE_DIR/cert_extensions.cnf"

echo "=== Starting creating certificate for $DEVICE_NAME (Algorithmus: Ed25519) ==="

# For debugging purposes only: Generate the Enrollment Root CA locally
# Later replaced by the actual PKI used by the office
if [ ! -f "$CA_CRT" ]; then
    echo "[+] No Root CA found. Creating Enrollment Root CA in '$CA_DIR'..."

    # Using ED25519 algorithm
    openssl genpkey -algorithm ed25519 -out "$CA_KEY"

    openssl req -x509 -new -nodes -key "$CA_KEY" -days 365 \
        -out "$CA_CRT" \
        -subj "/C=DE/ST=BW/L=Karlsruhe/O=chord-pki/CN=Enrollment-Root-CA" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -addext "subjectKeyIdentifier=hash"

    echo " -> Root CA created successfully!"
else
    echo "[+] Existing Root CA found in '$CA_DIR'. Using this one."
fi

echo "[+] Creating private key for $DEVICE_NAME in '$DEVICE_DIR'..."
openssl genpkey -algorithm ed25519 -out "$DEVICE_KEY"

echo "[+] Creating certificate signing request (CSR)..."
openssl req -new -key "$DEVICE_KEY" -out "$DEVICE_CSR" \
    -subj "/C=DE/ST=BW/L=Karlsruhe/O=chord-pki/CN=${DEVICE_NAME}"

# One time random token
TOKEN_ID=$(tr -dc A-Za-z0-9 </dev/urandom | head -c 16)
echo "[+] Generated random TokenID: $TOKEN_ID"

# this is openssl's way of adding a custom extension field
# OID 1.3.6.1.4.1.99999.1 is selected randomly, 1 = ISO, 3 = Identified Organization, 6 = DoD, 1 = Internet, 4 = Private, 1 = Enterprise, 9999 = Placeholder, 1 = First Custom Field
# Later to be replaced by an actual OID
cat > "$EXT_FILE" <<EOF
basicConstraints = CA:FALSE
keyUsage = digitalSignature
1.3.6.1.4.1.99999.1 = ASN1:UTF8String:${TOKEN_ID}
EOF

echo "[+] Signing new node certificate with Root CA..."
openssl x509 -req -in "$DEVICE_CSR" \
    -CA "$CA_CRT" -CAkey "$CA_KEY" -CAcreateserial \
    -out "$DEVICE_CRT" -days 1 \
    -extfile "$EXT_FILE"

# Cleanup
rm "$DEVICE_CSR"
rm "$EXT_FILE"

echo "=== Done! ==="
echo "Files can be found at:"
echo "- Root CA   : $CA_DIR/"
echo "- New node     : $DEVICE_DIR/"
echo ""
echo "For new node '$DEVICE_NAME' the following files have to be copied to the new node: (done automatically when using docker)"
echo " 1. $DEVICE_KEY"
echo " 2. $DEVICE_CRT"
echo " 3. $CA_CRT"