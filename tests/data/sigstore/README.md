Real signatures, for `tests/test_signature.cpp`. They contain only public data. Both sources are under Apache 2.0.

| File | Source |
|---|---|
| `cosign-linux-amd64.sigstore.json`, `cosign_checksums.txt.sigstore.json` | the cosign v3.1.7 release; the signed files are not here, the test uses their SHA-256 |
| `a.txt`, `a-v0.1`, `a-v0.3`, `a-rekor2`, `staging_root.json` | github.com/sigstore/sigstore-conformance, commit c1624868f2fc2ad15a67159304d70e8d74703294, `test/assets/bundle-verify`: `happy-path-v0.1`, `happy-path-v0.3`, `rekor2-happy-path` |

`tools/sigstore_conformance.py` runs the whole suite, with a fresh copy of the pinned commit.
