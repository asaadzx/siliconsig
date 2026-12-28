# SiliconSig

[![CI](https://github.com/asaadzx/siliconsig/actions/workflows/ci.yml/badge.svg)](https://github.com/asaadzx/siliconsig/actions/workflows/ci.yml)
[![Release](https://github.com/asaadzx/siliconsig/actions/workflows/release.yml/badge.svg)](https://github.com/asaadzx/siliconsig/actions/workflows/release.yml)
[![PyPI](https://img.shields.io/pypi/v/siliconsig.svg)](https://pypi.org/project/siliconsig/)
[![Python](https://img.shields.io/pypi/pyversions/siliconsig.svg)](https://pypi.org/project/siliconsig/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**TPM 2.0-backed file signing with offline verification.**

SiliconSig creates a P-256 ECDSA key inside a TPM, signs file digests inside that
TPM, and verifies signatures anywhere with only the public key. No plaintext
private key is written to disk or returned to Python.

## Why SiliconSig

- **The signing key stays in the TPM.** The files kept on disk are TPM-bound
  blobs, not a portable private key.
- **Verification needs no TPM.** Anyone with the file, signature, and public key
  can check it with `cryptography`.
- **Optional key protection.** Use a PIN, bind the key to measured-boot PCR
  values, or combine both in one policy.
- **Standard signature format.** The TPM produces DER ECDSA signatures. Tests
  also verify them with OpenSSL.
- **Complete key lifecycle.** Create, inspect, export, and rotate keys with
  simple commands.

## How it works

```mermaid
flowchart LR
    F[File] --> H[SHA-256 digest]
    H --> T[TPM 2.0 ECDSA key]
    T --> S[file.sig]
    F --> V[Verifier]
    S --> V
    P[public.pem] --> V
    V --> R{VALID or INVALID}
```

1. `init` creates a primary key and a P-256 signing child inside the TPM. It
   writes TPM-encrypted blobs to the state directory and exports the public key
   as `public.pem`.
2. `sign FILE` streams the file through SHA-256, asks the TPM to sign the
   32-byte digest, and writes `FILE.sig`.
3. `verify FILE SIG public.pem` checks the signature using only `cryptography`.
   It never imports the TPM module.
4. With `--pcrs`, `init` freezes the selected PCR values into a policy. `sign`
   opens a policy session, and the TPM refuses to sign if those PCRs changed.

### What is stored

| File | Safe to share? | Purpose |
| --- | --- | --- |
| `primary.ctx` | No | Saved TPM context for the primary key. Mode `0600`. |
| `key.priv` | No | TPM-encrypted private blob. Useless without this TPM. Mode `0600`. |
| `key.pub` | Yes | Public key blob in TPM format. |
| `public.pem` | Yes | Public key for verification. Distribute this. |
| `manifest.json` | Yes | Key metadata and artifact health. |
| `policy.dat` | Yes | PCR policy digest; only present with `--pcrs`. |
| `FILE.sig` | Yes | Detached ECDSA signature. |

The plaintext private key never leaves the TPM. Losing the TPM state means
losing that key; `public.pem` should be backed up and shared intentionally.

## Requirements

### Signing machine

- Linux with `tpm2-tools` 5.x.
- Python 3.10+ for the Python package, or the standalone binary.
- A TPM 2.0 device at `/dev/tpmrm0`, or the `swtpm` simulator.
- For hardware access, add your user to the `tss` group and log in again:

  ```bash
  sudo usermod -aG tss "$USER"
  tpm2_getcap properties-fixed
  ```

### Verifying machine

- Python with `cryptography`, or the standalone binary.
- No TPM and no `tpm2-tools` needed.

## Install

### Debian / Ubuntu via APT

```bash
curl -1sLf 'https://dl.cloudsmith.io/public/workspace-for-asaad/debian-ya9a/setup.deb.sh' | sudo -E bash
sudo apt-get install siliconsig
```

If you added the repository earlier, run `sudo apt-get update` before installing
a new version. Review the setup script before running it. The Cloudsmith
repository signing key fingerprint is `FDC549BB667CF404`.

### PyPI

```bash
python3 -m pip install siliconsig
```

### Standalone binary

```bash
curl -fsSLo siliconsig \
  https://github.com/asaadzx/siliconsig/releases/latest/download/siliconsig
chmod +x siliconsig
./siliconsig --version
```

The one-file binary bundles Python and `cryptography`. It still needs
`tpm2-tools` installed for signing.

### From source

```bash
git clone https://github.com/asaadzx/siliconsig.git
cd siliconsig
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

## Quick start

From a source checkout, start the local simulator:

```bash
source scripts/start_swtpm.sh
```

Or use a real TPM:

```bash
export TPM2TOOLS_TCTI=device:/dev/tpmrm0
```

The default TCTI is `swtpm:host=127.0.0.1,port=2321`. Then create a key and
sign a file:

```bash
siliconsig init
siliconsig sign demo/sample.txt
siliconsig verify demo/sample.txt demo/sample.txt.sig .siliconsig/public.pem
siliconsig tamper-demo demo/sample.txt
```

`verify` exits `0` for a valid signature and `1` for an invalid one, so it works
in shell scripts.

## Command reference

| Command | Purpose |
| --- | --- |
| `siliconsig init` | Create a TPM signing key and its state files. |
| `siliconsig sign FILE` | Sign `FILE`; writes `FILE.sig`. |
| `siliconsig verify FILE SIG PUB` | Verify offline with the public key. |
| `siliconsig tamper-demo FILE` | Flip one byte and prove verification fails. |
| `siliconsig list` | Show key metadata and artifact status. |
| `siliconsig export OUTPUT` | Copy `public.pem` to `OUTPUT`. |
| `siliconsig pgp-export` | Export the TPM key as an armored OpenPGP public key. |
| `siliconsig pgp-sign FILE` | Create an armored OpenPGP detached signature. |
| `siliconsig rotate` | Back up the old state and create a new key. |

Common options:

- `--state-dir DIR` selects the artifact directory. `SILICONSIG_STATE` is the
  environment fallback. Default: `.siliconsig`.
- `--hierarchy o|e` selects the TPM owner or endorsement hierarchy at `init`.
  Default: `o`.
- `--pin [PIN]` protects the key with a PIN. Omit the value to be prompted, or
  set `SILICONSIG_PIN`. Use the same option at `sign`.
- `--pcrs [LIST]` binds the key to PCR values. Omit the list to use
  `sha256:0,1,2,3,4,5,6,7`. A custom list uses one bank, for example
  `sha256:0,1,2`.
- `--version` prints the installed version.

PIN and PCR protection can be combined: the policy session includes both
`PolicyPCR` and `PolicyAuthValue`, so signing requires the correct PIN and
matching PCR values.

### Key lifecycle

```bash
siliconsig list
siliconsig export public.pem
siliconsig rotate --state-dir .siliconsig
```

`rotate` moves the old state directory to a timestamped `.bak.*` directory, then
creates a fresh key. Update verifiers with the new `public.pem`.

### Protected keys

```bash
siliconsig init --pin                 # prompt for a PIN
siliconsig sign FILE --pin            # prompt again at signing time

siliconsig init --pcrs                # bind to default PCRs 0-7
siliconsig init --pcrs sha256:0,1,2   # choose the PCR list
siliconsig init --pin --pcrs          # require both PIN and PCR values
```

A PIN passed directly on the command line is visible in the process list. Use
the prompt form or `SILICONSIG_PIN` for real secrets.

## Distributing signatures

Send the verifier three files:

1. The original file.
2. Its `.sig` file.
3. `public.pem` from the same key state.

```bash
siliconsig verify document.pdf document.pdf.sig public.pem
```

The signature proves that the file was not changed since signing. It does not
prove who signed it. Bind `public.pem` to a trusted registry or certificate if
identity matters.

## OpenPGP-compatible keys

The same TPM key can be exported as a standard OpenPGP (GnuPG-compatible)
public key and used to create armored detached signatures. The private key
still never leaves the TPM.

```bash
siliconsig pgp-export --userid "Your Name <you@example.com>" -o public.asc
siliconsig pgp-sign document.pdf -o document.pdf.asc

gpg --import public.asc
gpg --verify document.pdf.asc document.pdf
```

`pgp-export` writes `public.asc` in the state directory by default and prints
the OpenPGP fingerprint. `pgp-sign` writes `FILE.asc` by default. Both commands
accept `--state-dir`, `--pin`, and `-o/--output`. Use a User ID with an address
you control, or your privacy address, if the key will be published.

This supports ECDSA P-256 keys with SHA-256 only. OpenPGP encryption and
subkeys are not implemented.

## Release artifacts

GitHub releases include the wheel, sdist, standalone binary, DEB, RPM, and a
detached GPG `.asc` signature for each file. The release signing key is
`77468A8ADD063230`.

- Download releases: <https://github.com/asaadzx/siliconsig/releases>
- Python package: <https://pypi.org/project/siliconsig/>
- APT repository: `workspace-for-asaad/debian-ya9a` on Cloudsmith

## Development

```bash
sudo apt install tpm2-tools swtpm
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e . pytest ruff build pyinstaller
```

Run the same checks as CI:

```bash
ruff check siliconsig tests
ruff format --check siliconsig tests
python -m pytest -q
```

The test suite starts its own `swtpm` when available and skips TPM-dependent
tests when the tools are missing. To test a real TPM instead:

```bash
export SILICONSIG_TEST_TCTI=device:/dev/tpmrm0
python -m pytest -q
```

Run the end-to-end demo with:

```bash
bash scripts/demo.sh
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for design rules and change requirements.

## Package targets

| Target | Source | Status |
| --- | --- | --- |
| Debian / Ubuntu APT | Cloudsmith `workspace-for-asaad/debian-ya9a` | Ubuntu 26.04, 24.04, 22.04, 20.04; Debian 13, 12, 11 |
| Debian / Ubuntu direct | [packaging/deb/build_deb.sh](packaging/deb/build_deb.sh) | Buildable from source |
| PyPI | [pyproject.toml](pyproject.toml) | Published |
| Fedora / RHEL | [packaging/rpm/siliconsig.spec](packaging/rpm/siliconsig.spec) | RPM built for releases; Copr setup documented |
| Arch / AUR | [packaging/aur/PKGBUILD](packaging/aur/PKGBUILD) | Deferred; registration is closed |

Fedora Copr is separate from GitHub Actions. See
[packaging/copr/README.md](packaging/copr/README.md). An RPM from Copr is not a
pacman package; Arch support needs a real pacman repository or AUR package.

## Security and limitations

- The default key has empty authorization. Use `--pin` or `--pcrs` on a signing
  machine you care about.
- The TPM protects the key, not the signing decision. Malware running as your
  user can still ask an unprotected TPM key to sign a file.
- PIN and PCR policy can be combined with `init --pin --pcrs`.
- The tool proves integrity relative to a key, not the identity of the signer.
- There is no timestamp or serial number, so an old valid signature stays
  valid.
- File hashing is streamed, so memory use stays constant for large files.

Full details are in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## License

MIT. See [LICENSE](LICENSE).
