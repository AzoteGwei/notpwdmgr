#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Run the signature check over the official Sigstore conformance cases.

usage: sigstore_conformance.py BUILD_FOLDER [CLONE]

CLONE is a folder with github.com/sigstore/sigstore-conformance; without it,
the pinned commit is fetched into BUILD_FOLDER. The program accepts less than
the suite wants (see EXPECTED), and must never accept more.
"""
import pathlib
import subprocess
import sys

COMMIT = "c1624868f2fc2ad15a67159304d70e8d74703294"
URL = "https://github.com/sigstore/sigstore-conformance"
IDENTITY = ("https://github.com/sigstore-conformance/extremely-dangerous-public-oidc-beacon/"
            ".github/workflows/extremely-dangerous-oidc-beacon.yml@refs/heads/main")
ISSUER = "https://token.actions.githubusercontent.com"

# Valid cases that this program refuses on purpose. A release is one file,
# signed by cosign with its defaults: SHA-256, ECDSA P-256, an identity.
DSSE = "attestation (DSSE), not a signature of a file"
P384 = "SHA-384 with an ECDSA P-384 key"
MANAGED = "signed with a plain key, there is no identity"
EXPECTED = {
    "bundle-rekor1-ecdsa-p384": P384,
    "dsse-sha256-subject-ephemeral-p384-key": DSSE,
    "happy-path-intoto-in-dsse-v3": DSSE,
    "happy-path-v0.3-ephemeral-ecdsa-p384": P384,
    "intoto-with-custom-trust-root": DSSE,
    "managed-key-and-trusted-root": MANAGED,
    "managed-key-happy-path": MANAGED,
    "managed-key-happy-path-ecdsa-p384": MANAGED,
    "rekor2-dsse-happy-path": DSSE,
    "rekor2-dsse-sha256-subject-ephemeral-p384-key": DSSE,
    "rekor2-ephemeral-ecdsa-p384": P384,
    "rekor2-server-ecdsa-p384": P384,
}


def main() -> None:
    build = pathlib.Path(sys.argv[1]).resolve()
    clone = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else build / "sigstore-conformance"
    if not clone.exists():
        subprocess.run(["git", "init", "-q", clone], check=True)
        subprocess.run(["git", "-C", clone, "fetch", "-q", "--depth", "1", URL, COMMIT], check=True)
        subprocess.run(["git", "-C", clone, "checkout", "-q", "FETCH_HEAD"], check=True)
    head = subprocess.run(["git", "-C", clone, "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    if head != COMMIT:
        sys.exit(f"{clone} is at {head}, expected {COMMIT}")
    subprocess.run(["meson", "compile", "-C", build, "verify_bundle"], check=True, stdout=subprocess.DEVNULL)

    cases = clone / "test/assets/bundle-verify"
    bad = accepted = refused = 0
    seen = set()
    for case in sorted(p for p in cases.iterdir() if p.is_dir()):
        def given(name: str, default: str) -> str:
            return (case / name).read_text().strip() if (case / name).exists() else default
        args = [build / "verify_bundle", case / "artifact" if (case / "artifact").exists() else cases / "a.txt",
                case / "bundle.sigstore.json", given("identity", IDENTITY), given("issuer", ISSUER)]
        if (case / "trusted_root.json").exists():
            args.append(case / "trusted_root.json")
        run = subprocess.run(args, capture_output=True, text=True)
        if run.returncode not in (0, 1):
            print(f"CRASH     {case.name}: {run.returncode} {run.stderr}")
            bad += 1
            continue
        valid, wanted = run.returncode == 0, not case.name.endswith("_fail")
        accepted, refused = accepted + valid, refused + (not valid)
        note = ""
        if case.name in EXPECTED:
            seen.add(case.name)
            wanted, note = False, f"  [the suite accepts it; {EXPECTED[case.name]}]"
        bad += valid != wanted
        print(f"{'ok  ' if valid == wanted else 'WRONG'} {case.name}: {run.stdout.strip()}{note}")
    bad += len(EXPECTED.keys() - seen)
    print(f"{accepted} accepted, {refused} refused, {len(seen)} of them although the suite accepts them, {bad} wrong")
    sys.exit(bad != 0)


if __name__ == "__main__":
    main()
