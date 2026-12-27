Public test data, made on 2026-12-26 with sq 1.5.1. The private keys were thrown away.

- `alice.asc`: a certificate that never expires.
- `mallory.asc`: another one. Mallory has added Alice's primary key to it as a subkey
  that encrypts. Anybody can do that: only a subkey that signs has to agree.
  Made with `sq key subkey bind --cert-file=mallory.key --key=<Alice's fingerprint>
  --cannot-sign --can-encrypt=universal --cannot-authenticate`.
- `alice-signed.asc`: the text `hi`, signed by Alice.
