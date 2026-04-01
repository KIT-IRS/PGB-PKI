This directory contains demo-only smartcard enrollment fixtures for the post-lock admission flow.
They are intentionally kept in the repository to make the behavior easy to reproduce and are not meant for real deployments.

Place the external smartcard trust anchor here as:

`demo/smartcard-root-ca/smartcard-root-ca.crt`

The Docker image copies this directory to:

`/etc/chord-pki/smartcard-root-ca`

This certificate is intended only for external enrollment verification during post-lock admission.
It is separate from the dynamically generated cluster root CA used for internal `LDevID-*` issuance.


### Generation of Smartcard Certificate

```
openssl genpkey -algorithm ED25519 -out smartcard-root-private.key
```

```
openssl req -new -x509 \
  -key smartcard-root-private.key \
  -out smartcard-root-ca.crt \
  -days 3650 \
  -subj "/C=DE/CN=Smartcard Root CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash"
```

to show certificate:

`openssl x509 -in smartcard-root-ca.crt -text -noout`
