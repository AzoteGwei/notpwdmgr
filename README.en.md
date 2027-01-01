# notpwdmgr

English · [繁體中文](README.md)

notpwdmgr is an offline manager for passwords, keys, and files on Linux. You can group the login password, one-time password, recovery codes, and attachments for an account together, and view or update each one separately. Each vault is stored as a single `.npw` file.

[First use](#first-use) · [Managing keys](#managing-keys-and-recipients) · [Backup and restore](#backing-up-and-restoring-a-vault) · [Security protections and limits](#security-protections-and-limits) · [Building from source](#building-from-source)

## First use

The Linux AppImage targets x86-64 systems with glibc 2.38 or later and GTK 3. Based on package versions, Debian 13 (the base for Tails 7), Ubuntu 24.04, and newer releases meet these requirements.

### Verify before running

Download the AppImage and the matching `.AppImage.sigstore.json` signature bundle into the same folder. **Before running the app**, follow the [download verification steps](DEVELOPMENT_SIGNING.en.md#verify-after-downloading) on a computer with internet access using `cosign verify-blob` to check the source and version. Do not run the AppImage if verification fails. Copy both files together when moving them to an offline computer.

The app also checks its own file for damage on startup. That self-check cannot prove where the file came from, because anyone who can replace the binary can also remove the check.

### Launch the app

Open a terminal in the download folder. Replace `<version>` with the version you verified, without the leading `v`. Check that the name matches the exact file you verified before running it.

```sh
f='notpwdmgr-<version>-x86_64.AppImage'
chmod +x "$f" && "./$f"
```

- If FUSE is unavailable, pass `--appimage-extract-and-run` before any app options. The AppImage extracts itself to `/tmp` first.
- The app starts in English by default. Switch languages from **View → Language**, or start with `--lang zh_TW` (Traditional Chinese) or `--lang zh_CN` (Simplified Chinese). Opening a vault uses the language saved in that vault. Some file dialogs use GTK system translations and fall back to English when a translation is missing.

### Create or open a vault

To open an existing vault, click **Open vault…** (Ctrl+O), drag a `.npw` file onto the start screen, or pass the vault path at the end of the launch command (for example, `./vault.npw`).

To create your first vault:

1. Click **New vault…** (Ctrl+N). Keep the default **Encrypted vault** for everyday use and click **Continue**.
2. Choose a folder and file name. The `.npw` extension is added automatically.
3. Enter and confirm the vault passphrase, then click **Create vault**. **If you forget the passphrase, the vault cannot be reopened.**

Encrypted vaults lock automatically after 5 minutes of inactivity, discarding unsaved input. Press Ctrl+L to lock immediately. Copied data is cleared from the clipboard after 30 seconds if notpwdmgr still owns the clipboard.

### When to use an unencrypted vault

Use **Unencrypted vault** only on an offline computer when the file lives on an encrypted volume such as VeraCrypt or LUKS. Anyone with the file can read its contents, and copies made outside the encrypted volume remain unencrypted. Unencrypted vaults do not auto-lock or clear the clipboard.

Press Ctrl+W to close the vault before unmounting the volume; otherwise the system may report the volume as busy.

**Before opening a vault from an older release**, [back up the original file](#backing-up-and-restoring-a-vault). Current releases open 0.1.0 vaults, but 0.1.0 cannot recognize keys, recipients, or one-time passwords written by newer versions and cannot open a level that contains them.

## Organizing items for an account

Folders, passwords, and attachments in the left tree are called items. New items are placed under the currently selected item. For an email account, store the login password and recovery codes separately so you can update one without touching the other:

1. Select **Item → Add folder…** and name it `Email`.
2. Select `Email`, then choose **Item → Add password…** to store the login password.
3. Select `Email` again, choose **Item → Add memo…**, and paste the recovery codes.

Each item holds at most one piece of content, nested up to 16 levels deep. To add another account at the root, choose **Item → Add at the top level…**.

- Press **Ctrl+F** to search names, descriptions, and tags. Select an item and press **F2** to edit those fields, set an expiration date, or change the icon.
- On the **Icon** tab, search Twemoji, Lucide, and Simple Icons, or load your own PNG or Aegis icon pack. **View → Icon style** changes the icon style across the app.

### Recovering an older password

Updating a password moves the previous value to **History**. Select the password item, press **F2**, and choose the older entry on the **History** tab. Click **View or save…** to inspect it, or **Restore this version** to replace the current password.

Restores and **Delete permanently…** take effect immediately. Deleting an item also deletes all child items and their history.

## One-time passwords

Select the account folder, choose **Item → Add one-time password…**, enter the setup details from the service, and save. Select the item whenever you need a code.

- **TOTP and Steam** codes update over time. If an offline computer's clock differs from your phone's, click **Adjust time…**. The offset applies only to timed codes inside notpwdmgr and resets when you quit.
- **HOTP** uses a counter. Click **Next code** once for each new code. Each click advances the counter, so the vault must be writable.

## Encrypting, decrypting, signing, and verifying

Press **Ctrl+E** to open **Notepad**, then paste text or drop a file. Select recipients to encrypt, or select one of your own signing keys to sign. When decrypting or verifying, Notepad searches the vault for matching keys.

Notepad does not save automatically. Click **Save as…** or **Store in the vault…** to keep the output. For detached signatures, keep the original text or file, since verification requires both the original content and the signature. Creating or verifying SSH signatures requires the system `ssh-keygen` binary.

## Managing keys and recipients

Press **Ctrl+K** to open **Keys and recipients** and view age, OpenPGP, and SSH keys along with their expiration dates.

- Add your own keys with **New key…** or **Import private key…**. To replace an existing key, select it in the list and click **Replace…**.
- Add someone else's public key with **Add recipient…**. To let others send you encrypted messages, open your key card, click **Copy public key** or **Save public key…**, and share the public key.
- To extend an OpenPGP key's expiration date, select your key and click **Change expiration date…**. This requires a writable vault containing the unlocked primary private key. Send the updated public key to anyone holding an older copy.

### Key passphrases after import

Importing a private key does not modify the original file. Note how the copy inside the vault is protected:

- **OpenPGP** asks for the key passphrase once during import and removes it from the stored copy. In an unencrypted vault, anyone with the vault file can read that private key.
- **SSH** keeps its original passphrase. You must enter the passphrase each time you sign with that key.

### Using OpenPGP private subkeys on another computer

To keep the primary private key on an offline computer while signing or decrypting on another machine, select your OpenPGP v4 key in **Keys and recipients**. Both export options require an unlocked primary private key that has not been revoked. Subkey export is unavailable for v6 keys.

- Click **Export all private subkeys…** to export every subkey.
- To export only specific subkeys, click **Manage subkeys…**, then **Export selected private subkeys…**, and check the subkeys you need. This option appears only when the primary key and all subkeys use cv25519 and all private subkeys are present and unlocked.

Both exports include the public primary key and exclude the primary private key and any whole-key revocation certificate. **Do not use Copy private key to transfer subkeys**, as it copies the primary private key and any attached revocation certificate as well.

Set and confirm an export passphrase, click **Export private subkeys**, and then click **Save as…**. If you leave both passphrase fields blank, anyone with the file can use the exported subkeys. On the target computer, import the file with GnuPG (for example, `gpg --import subkeys.asc` in that folder), then delete the export file.

### Managing OpenPGP subkeys

Select an OpenPGP key in **Keys and recipients** and click **Manage subkeys…** to inspect full fingerprints, usages, and expiration dates. Adding, rotating, or revoking subkeys requires a writable vault and a valid, unlocked primary private key that can certify.

- **Add subkey…**: choose the usage, then the algorithm.
- **Rotate subkey…**: available only for non-revoked, single-usage subkeys that do not certify. The replacement inherits the original usage and can use a different algorithm. The old subkey remains in the vault so you can still decrypt older messages; expire or revoke it separately.
- **Revoke subkey…**: check the fingerprint before confirming. Restoring an older vault backup cannot undo a published revocation.

After saving changes, return to the key card to copy or save the updated public key and share it with others. notpwdmgr does not distribute public keys automatically, so correspondents may keep using old subkeys until you share the update.

#### Algorithms by primary key version and usage

The **Suite** column lists the profile names passed to the bundled `sq` tool.

| Primary key | Suite | Signing or authentication | Encryption |
|---|---|---|---|
| v4 | cv25519 | EdDSA Ed25519 | ECDH Curve25519 |
| v6 | mldsa65-ed25519 | ML-DSA-65+Ed25519 | ML-KEM-768+X25519 |
| v6 | mldsa87-ed448 | ML-DSA-87+Ed448 | ML-KEM-1024+X448 |
| v6 | cv25519 | Ed25519 | X25519 |
| v6 | cv448 | Ed448 | X448 |
| v4, v6 | rsa2k, rsa3k, rsa4k | RSA 2048, 3072, 4096-bit | RSA 2048, 3072, 4096-bit |

## Backing up and restoring a vault

To back up a vault, press **Ctrl+W** to close it, then copy the `.npw` file. Store backups of unencrypted vaults on an encrypted volume. **Backups made before a passphrase change still require the old passphrase.**

To test or restore a backup, copy it to a separate location without overwriting the original. Press **Ctrl+O** to open the copy and choose **Vault → Check the vault for damage**. Only replace the original after the check passes and you have verified your data.

To save a copy with a different encryption setting while a vault is open:

- **Vault → Save encrypted copy…** creates and opens an encrypted copy. The original file remains unencrypted.
- **Vault → Save unencrypted copy…** writes a file anyone can read, while keeping the original encrypted vault open.

### Exporting current content without notpwdmgr

The commands below read the `files` view to write every item's current content and description as **unencrypted files**. History, tags, icons, and expiration dates are not included. Keep the original `.npw` file for complete backups.

Run these commands only on vaults you trust. Copy the closed vault into an empty folder on an encrypted volume and name the copy `vault.npw`. Open Bash in that folder and run the command matching your vault type. Use a fresh folder each time to avoid overwriting existing files.

**Unencrypted vaults** are standard SQLite databases. Use the official `sqlite3` CLI:

```sh
mkdir -m 700 out && cd out &&
sqlite3 -readonly ../vault.npw "SELECT writefile(path, sqlar_uncompress(content, sz)) FROM files;"
```

**Encrypted vaults** use the standard SQLCipher 4 format. Use the official `sqlcipher` CLI. The command prompts for the vault passphrase without echoing it and opens the copy with `PRAGMA key`:

```bash
mkdir -m 700 out && cd out && (
    IFS= read -rs -p 'Vault passphrase: ' passphrase || exit 1
    printf '\n' >&2
    printf "PRAGMA key='%s';\n" "${passphrase//\'/\'\'}"
    printf '%s\n' 'SELECT writefile(path, sqlar_uncompress(content, sz)) FROM files;'
) | sqlcipher -batch -bail -readonly ../vault.npw
```

Inspect the `out` directory afterward. Item descriptions are written to `description.txt`. Overlong or duplicate paths may fail to write or overwrite one another.

## Security protections and limits

### Network and other processes

On startup, notpwdmgr installs a Linux seccomp filter that blocks network sockets for itself and its child processes, allowing only local Unix sockets needed for display and input methods. To check the filter, run `"./$f" --network-test` in the same terminal with `f` set to the verified filename as shown in [Launch the app](#launch-the-app).

Other programs on the computer can still access the network. While a vault is open, malicious software running under the same user account may read decrypted data. Anyone or any process that can read an unencrypted vault file can read its contents even when the vault is closed.

Some Linux distributions print `Glycin running without sandbox` to the terminal. Because notpwdmgr blocks creating new namespaces, the system icon decoder runs without its own sandbox, while still inheriting the network restriction above.

### Deletion and memory wiping

- Deleting an item or clicking **Delete permanently…** in History overwrites and rebuilds the vault file. Flash storage may retain old blocks that the app cannot overwrite. Use an encrypted volume to protect that data, and remember that older backups still contain deleted items.
- After using passwords, memos, private keys, and attachments, notpwdmgr wipes their buffers with `explicit_bzero`. The default mimalloc allocator adds a second wiping layer for copies freed by libraries such as GTK. Building with `-Dallocator=system` removes that second layer.
- Wiping does not cover open vault caches, content currently shown on screen, item names, descriptions, or search text, and it cannot reclaim copies already taken by the desktop environment or a clipboard manager. Unencrypted vaults do not clear the clipboard automatically.

### What key tools can see

Private keys and plaintext are passed to `age` and `sq` over pipes. When signing with an SSH private key, notpwdmgr passes the key to `ssh-keygen` through an in-memory file (`memfd`) rather than writing a temporary file to disk; this requires Linux 5.1 or later. The signing namespace appears in the command-line arguments and may be visible to other users on the same machine.

## Building from source

### Compile and test

Install Python 3, Meson 1.3 or later, Ninja, GCC and G++ 14, gettext, pkg-config, and the `sqlite3` CLI, plus development packages for wxWidgets 3.2, GTK 3, Fontconfig, Pango, OpenSSL, and zlib. Meson fetches SQLCipher and downloads mimalloc if it is not installed. To use hardened_malloc instead, pass `-Dallocator=hardened_malloc` to `meson setup build`.

OpenPGP operations and SSH key generation require `sq`. Run the steps below before configuring Meson. Building `sq` also requires curl, tar, xz, Perl, Make, patch, capnproto, and libclang (see [build-sq.sh](tools/build-sq.sh)). Set `DEPS` to a dedicated empty directory on the first run.

```sh
python3 tools/fetch_assets.py
python3 tools/fetch_programs.py
export DEPS=~/npw-sq
tools/build-sq.sh fetch && tools/build-sq.sh
CC=gcc-14 CXX=g++-14 meson setup build
meson compile -C build && meson test -C build
```

### Build an AppImage

With Docker or Podman installed, run the following in a Git working tree:

```sh
packaging/reproduce.sh
```

The script archives the latest commit (excluding uncommitted changes), verifies pre-recorded SHA-256 hashes when downloading dependencies, builds offline inside a pinned container, writes the output to `dist/`, and prints its SHA-256.

To reproduce a signed release, check out the release commit and pass the same [signing configuration](DEVELOPMENT_SIGNING.en.md#reproducing-a-signed-appimage), including `NPW_SIGNING_IDENTITY` and `NPW_SIGNING_ISSUER`. The resulting AppImage should match the release byte for byte.

### Reproducible builds

The [GitHub Actions reproduce workflow](.github/workflows/reproduce.yml) builds first on Ubuntu 26.04 and passes only the AppImage SHA-256 to an Ubuntu 24.04 runner, which builds independently in a different directory. The run summary lists both hashes. When they match, regular runs upload a single `.AppImage` artifact.

If the hashes differ, the workflow fails and attempts to rebuild the first result on the second runner. Only when that rebuild matches the first hash does the workflow generate a diffoscope report. Both runners use the pinned Ubuntu 24.04 container defined in [Containerfile](packaging/Containerfile); maintainer steps for updating the package snapshot are documented in [Updating the Ubuntu package snapshot](DEVELOPMENT_SIGNING.en.md#updating-the-ubuntu-package-snapshot).

## Licenses

notpwdmgr source code is licensed under [BSD-3-Clause](LICENSE). Full texts of third-party licenses are in [licenses/](licenses/) and viewable in **About**.

Icons and emoji come from [Twemoji](https://github.com/jdecked/twemoji) (CC-BY 4.0), [Lucide](https://lucide.dev) (ISC), and [Simple Icons](https://simpleicons.org) (CC0). Fonts are from [Noto](https://notofonts.github.io) (OFL 1.1). Brand marks belong to their respective trademark holders; their inclusion does not imply endorsement or affiliation.

The AppImage bundles two standalone programs: `age` (BSD-3-Clause) and Sequoia `sq` (LGPL). Every release includes the `sq` source archive and the patches applied by this project.
