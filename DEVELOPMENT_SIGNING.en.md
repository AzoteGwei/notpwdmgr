# Verifying AppImages and Signing Releases

English · [繁體中文](DEVELOPMENT_SIGNING.md)

## Verify after downloading

**Verify the download with cosign before running the AppImage for the first time.** On a computer with internet access, install cosign 3 from your distribution's packages or the [official cosign releases page](https://github.com/sigstore/cosign/releases). Download both files for the same release into one folder:

```text
notpwdmgr-<version>-x86_64.AppImage
notpwdmgr-<version>-x86_64.AppImage.sigstore.json
```

Confirm the GitHub owner, repository name, and version from a trusted source outside the download page. Anyone who can replace the download files can also edit the verification commands shown on that page. In the folder containing both files, replace `<owner>/<repo>` with the repository you trust and both `<version>` placeholders with the version number without a leading `v` (for example, `0.2.0`), then run:

```sh
f='notpwdmgr-<version>-x86_64.AppImage'
cosign verify-blob --bundle "$f.sigstore.json" \
  --certificate-identity "https://github.com/<owner>/<repo>/.github/workflows/release.yml@refs/tags/v<version>" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$f"
```

**Proceed only if cosign prints `Verified OK`.** If verification fails, do not run the AppImage. Check the file name, repository, and version, and re-download both files if needed.

When moving the release to an offline computer, copy both files together (for example, onto the same optical disc). Keep their original names in the same folder so the app can find the signature bundle.

### What this verification proves

GitHub Actions signs the AppImage with [cosign](https://github.com/sigstore/cosign) without storing a long-term private key. A passing check proves the AppImage was signed by the `release.yml` workflow of the specified repository and tag. It does not rule out a compromised repository or bugs in the source code.

- Keep the exact tag in `--certificate-identity` to prevent downgrade to an older release. Do not switch to `--certificate-identity-regexp` with a partial match.
- The `.sha256` file on the release page detects download corruption, not who published the file.
- The app's startup integrity check does not replace `cosign verify-blob`, because anyone who can replace the binary can remove that check.

## Re-verifying on an offline computer

To verify again on an offline computer, you need a trusted copy of cosign 3 and Sigstore's `trusted_root.json`. On an online computer, run the following so cosign fetches and verifies the root data via TUF starting from its embedded root:

```sh
cosign initialize
cp ~/.sigstore/root/*/targets/trusted_root.json .
```

Transfer cosign and `trusted_root.json` to the offline computer through a trusted channel. If the tool, trust root, and AppImage all come from the same potentially tampered medium, the check does not independently confirm provenance.

On the offline computer, place `trusted_root.json` next to the AppImage and signature bundle, substitute the verified repository and version, and run the command below. Again, proceed only if it prints `Verified OK`.

```sh
f='notpwdmgr-<version>-x86_64.AppImage'
cosign verify-blob --trusted-root trusted_root.json --bundle "$f.sigstore.json" \
  --certificate-identity "https://github.com/<owner>/<repo>/.github/workflows/release.yml@refs/tags/v<version>" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$f"
```

## Startup integrity check

Official AppImages verify themselves in the background on every launch without network access and without delaying the window. No notification appears when the check passes. You can view the signer identity and signing time in **About**.

If the signature bundle is missing or the check fails, the app shows a warning with **Quit** (default) and **Continue anyway**. Choose **Quit**, check both file names and locations, and re-verify with cosign. If doubts remain, re-download and verify again.

To run only the integrity check without opening a window, run the following after verifying the download with cosign (substituting `<version>`):

```sh
f='notpwdmgr-<version>-x86_64.AppImage'
chmod +x "$f"
"./$f" --check-signature
```

| Exit code | Meaning |
|---|---|
| `0` | The file matches the signed version. |
| `1` | The signature bundle is missing or the check failed. |
| `2` | No signer identity was configured at build time. |

### Technical details of the integrity check

The app reads the file at `$APPIMAGE` and the adjacent `.sigstore.json`, using the `src/trusted_root.json` embedded at build time and without relying on the system clock. It verifies:

- The AppImage SHA-256 digest and signature.
- The Fulcio certificate: validity at signing time, code-signing extended key usage, exact identity and OIDC issuer match, and Certificate Transparency log signed certificate timestamps (SCTs).
- The Rekor transparency log entry: matching file digest, signature, and certificate, plus inclusion proof and checkpoint. Rekor v1 entries also verify the signed entry timestamp (SET).
- The RFC 3161 timestamp in the bundle. Rekor v2 has no SET, so an RFC 3161 timestamp is required to establish signing time.
- Key validity for each public key at the relevant timestamp.

Only the release signing format is accepted (SHA-256, ECDSA P-256, single log entry). Unrecognized fields in the signature bundle cause verification to fail. DSSE attestations and plain public-key signatures are not supported.

## Building from source

Local builds do not require a signer identity. Without one, the app skips the startup integrity check without warning, and **About** displays `This build doesn’t include signature verification.`

SQLCipher requires libcrypto regardless of whether signature verification is enabled. Standard development builds can use the system OpenSSL development package, such as `libssl-dev` on Debian.

For AppImage builds, [build-appimage.sh](packaging/build-appimage.sh) passes `-Dstatic_deps=true` and locates static libcrypto via `PKG_CONFIG_PATH`. The [container build script](packaging/container-build.sh) builds this library automatically. Outside the container, run `DEPS=~/npw-deps tools/build-openssl.sh` and reuse the same `DEPS` directory when packaging.

### Reproducing a signed AppImage

Check out the release tag's commit and set the same two public parameters. Both Meson options must be set together or left empty; setting only one is an error.

| Meson option | Value for GitHub Actions releases |
|---|---|
| `signing_identity` | `https://github.com/<owner>/<repo>/.github/workflows/release.yml@refs/tags/v<version>` |
| `signing_issuer` | `https://token.actions.githubusercontent.com` |

Replace `<owner>`, `<repo>`, and `<version>`, then run the following. `packaging/reproduce.sh` builds from the current Git commit and excludes uncommitted changes.

```sh
export NPW_SIGNING_IDENTITY='https://github.com/<owner>/<repo>/.github/workflows/release.yml@refs/tags/v<version>'
export NPW_SIGNING_ISSUER=https://token.actions.githubusercontent.com
packaging/reproduce.sh
```

Compare the SHA-256 of the AppImage in `dist/` against the published release. These variables only set which signer the app checks on startup; they do not create a signature bundle.

If you sign locally with an email identity using `cosign sign-blob --bundle`, set `signing_identity` to the certificate email address and `signing_issuer` to the OIDC issuer used for login (for example, `https://github.com/login/oauth`).

## Releasing from your own repository

[release.yml](.github/workflows/release.yml) derives the signer identity from the GitHub repository name and release tag. Forks can reuse this workflow without code changes or stored signing keys.

### Before the first release

1. Enable GitHub Actions in repository settings.
2. Open **Settings → Rules → Rulesets** and add a tag ruleset for `v*` restricting who can create, update, or delete those tags. **Anyone permitted to push version tags can sign releases as this repository.**
3. Open **Settings → General → Releases** and enable **Enable release immutability** so published assets and tags cannot be altered.

### Updating Sigstore public keys before each release

AppImages embed `src/trusted_root.json` at build time. If Sigstore rotates keys, an outdated file can cause new releases to warn on startup. On an online computer, check for updates and pass the full 40-character commit ID from `sigstore/root-signing`:

```sh
tools/update_trusted_root.sh '<commit-id>'
```

The script compares the file at that commit with the file cosign fetches via TUF. Only when both match does it update `src/trusted_root.json` and record the source and SHA-256 in `tools/trusted_root.lock`. Meson stops configuration if the file hash does not match the lockfile. Already published AppImages continue using the keys embedded when they were built.

### Updating the Ubuntu package snapshot

Both runners in the [reproduce workflow](.github/workflows/reproduce.yml) use the pinned Ubuntu 24.04 container in [Containerfile](packaging/Containerfile). The base image is pinned by its `FROM` digest, and `SOURCE_DATE_EPOCH` controls output timestamps. To update the package snapshot:

1. Update `ARG SNAPSHOT` using a UTC timestamp in `YYYYMMDDThhmmssZ` format.
2. Check the `Filename` and `SHA256` of `ca-certificates` in the new snapshot's `Packages` index, and update the download path and checksum near the top of the Containerfile.
3. Commit the change, re-run CI and the dual-runner build, and verify that both AppImage hashes match.

### Testing signature verification

```sh
meson test -C build signature signature_off
tools/sigstore_conformance.py build
```

The second command downloads the pinned Sigstore conformance suite on first run and lists any expected differences with reasons. The verifier may reject formats accepted by the official suite, but must never accept a signature the suite marks invalid.

### Publishing a release

Update `version` in `meson.build`, review and commit all release changes, replace `<version>` below with the same version string, and push the tag. **Pushing the tag triggers the release.**

```sh
git tag 'v<version>' && git push origin 'v<version>'
```

The workflow runs five jobs in order. If any step fails, subsequent steps stop.

1. **Check version (`check`).** Confirms the tag equals `v` plus `version` in `meson.build`.
2. **Reproduce AppImage (`build`).** Calls [reproduce.yml](.github/workflows/reproduce.yml) to build the AppImage on two runners and compare SHA-256 hashes. Packaging fails if `sq` is missing. Regular CI uploads only one AppImage; tag releases pass `release_bundle: true` to hand the verified AppImage, `sq` source archive, and both `.sha256` files to the next job.
3. **Sign AppImage (`sign`).** The only job allowed to request an OIDC token. It does not execute repository code; it checks the AppImage SHA-256, signs it with cosign, and verifies the resulting `.sigstore.json` bundle.
4. **Check startup behavior (`start`).** Runs the AppImage with `--check-signature` inside a network-disabled container to confirm the integrity check passes.
5. **Upload and publish (`publish`).** The only job with repository write permission. It verifies both hashes, uploads all five files to a draft release, and publishes it. Tags containing `-` are marked as pre-releases.

The bundled `sq` binary is a standalone LGPL program. Keep `sq-<sq-version>-source.tar.xz` on the release page so users can obtain the corresponding source code.

If a release fails, fix the issue and use a new version number instead of moving the existing tag. After the first successful release, follow [Verify after downloading](#verify-after-downloading) on the published files, launch the app, and confirm the signer identity and signing time in **About**.
