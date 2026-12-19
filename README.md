# SiliconSig

A small command-line tool that creates a digital signature with a key held by a
**TPM 2.0 chip**, and verifies that signature anywhere using only a public key.

The private key is generated inside the TPM and never appears in a file or in
process memory as plaintext. Verification needs no TPM at all, so anyone can
check a signature on an ordinary laptop.

---

## 1. Architecture

```text
                        SIGNING MACHINE (has TPM)
  +---------------------------------------------------------------+
  |  file ----> SHA-256 (Python) ----> 32-byte digest              |
  |                                        |                      |
  |                                        v                      |
  |  +------------- TPM 2.0 (swtpm or /dev/tpmrm0) ------------+  |
  |  |  primary key (from TPM seed, never exported)             |  |
  |  |        |                                                |  |
  |  |        v                                                |  |
  |  |  P-256 / ECDSA signing key  -- sign(digest) --> sig     |  |
  |  +--------------------------------------------------------+  |
  |              ^                                     |         |
  |              | load encrypted blobs                v         |
  |  primary.ctx  key.pub  key.priv              <file>.sig        |
  |  public.pem ----------------------------------------------+    |
  +-----------------------------------------------------------|---+
                                                             |
                                   share file, .sig, public.pem
                                                             v
                        VERIFYING MACHINE (no TPM needed)
  +---------------------------------------------------------------+
  |  SHA-256(file) + public.pem + .sig  --(cryptography)--> VALID |
  +---------------------------------------------------------------+
```

The same flow as a sequence diagram:

```mermaid
sequenceDiagram
    participant U as User
    participant C as SiliconSig CLI
    participant T as TPM (swtpm or hardware)
    participant V as Verifier (no TPM)

    U->>C: init
    C->>T: createprimary + create (P-256 ECDSA)
    T-->>C: encrypted private blob + public blob
    C->>T: readpublic -f pem
    T-->>C: public.pem
    U->>C: sign file
    C->>C: SHA-256(file)
    C->>T: load blobs + sign digest
    T-->>C: DER signature
    C-->>U: file.sig
    U->>V: file, file.sig, public.pem
    V->>V: SHA-256(file) + public-key verify
    V-->>U: VALID or INVALID
```

### What stays inside the TPM vs. what is stored on disk

| Item | Location | Can it be read by an attacker who steals the disk? |
| --- | --- | --- |
| Primary private key | TPM only | No. Derived from the TPM seed. |
| P-256 private key | Generated in TPM; exported only as an encrypted blob | No. The blob is sealed by the primary key. |
| ECDSA nonce | TPM only, fresh for every signature | No. |
| `primary.ctx` | Disk (mode `0600`) | Encrypted TPM context; only this TPM can load it. |
| `key.priv` | Disk (mode `0600`) | Encrypted; useless without this TPM. |
| `key.pub` | Disk | Public data. |
| `public.pem` | Disk | Public data; meant to be shared. |
| `<file>.sig` | Disk | Public data; contains no key material. |

The important claim to defend: **the plaintext private key never leaves the
TPM.** `key.priv` is a ciphertext that the TPM can load but a offline attacker
cannot use.

---

## 2. Prerequisites

- Linux with `tpm2-tools` 5.x: `sudo apt install tpm2-tools`
- Python 3.10+ and `cryptography` (installed by the packaging step below).
- For development and demos, `swtpm`: `sudo apt install swtpm`
- For real hardware, an accessible TPM 2.0 device (`/dev/tpmrm0` recommended).
  Your user must be in the `tss` group:

  ```bash
  sudo usermod -aG tss "$USER"
  # log out and back in, then check: tpm2_getcap properties-fixed
  ```

The local swtpm simulator is the default, so you can develop and demo without
special device permissions. Real hardware is a one-variable toggle.

---

## 3. Install

### Debian / Ubuntu (APT)

```bash
curl -1sLf 'https://dl.cloudsmith.io/public/workspace-for-asaad/debian-ya9a/setup.deb.sh' | sudo -E bash
sudo apt-get install siliconsig
```

Review the setup script before running it. The repository signing key
fingerprint is `FDC549BB667CF404`.

### PyPI

```bash
python3 -m pip install siliconsig
```

### From source

```bash
cd siliconsig
python3 -m pip install -e .
```

All three install the `siliconsig` command. You can also run it from the
repository without installing: `python3 -m siliconsig.cli ...`.

Start the simulator in the shell where you will run the tool:

```bash
source scripts/start_swtpm.sh
```

To use real hardware instead, set the TCTI before running any command:

```bash
export TPM2TOOLS_TCTI=device:/dev/tpmrm0
```

Artifacts go to `./.siliconsig` by default. Override with `--state-dir` or
`SILICONSIG_STATE`.

---

## 4. Usage

```bash
source scripts/start_swtpm.sh                     # or export a hardware TCTI
siliconsig init                                   # create the TPM signing key
siliconsig sign demo/sample.txt                   # writes demo/sample.txt.sig
siliconsig verify demo/sample.txt demo/sample.txt.sig .siliconsig/public.pem
siliconsig tamper-demo demo/sample.txt            # flip a byte, expect INVALID
```

Optional key protection, chosen at `init` time:

```bash
siliconsig init --pin                             # prompt for a key PIN
siliconsig init --pcrs                            # bind to default PCRs 0-7
siliconsig init --pcrs sha256:0,1,2                # choose the PCR list
```

`--pin` and `--pcrs` cannot be combined; tpm2-tools 5.7 cannot merge both
policies. A PCR-bound key only signs while those PCRs still hold the values
recorded at `init`.

`verify` exits `0` for a valid signature and `1` for an invalid one, so it can
be used in shell scripts.

---

## 5. How it works

### `init` — create the key hierarchy

```text
tpm2_flushcontext -t
tpm2_createprimary -Q -C o -g sha256 -G ecc256 -c primary.ctx
tpm2_flushcontext -t
tpm2_create -Q -C primary.ctx -G ecc256:ecdsa -g sha256 \
            -a sign|fixedtpm|fixedparent|sensitivedataorigin|userwithauth \
            -u key.pub -r key.priv
tpm2_load -Q -C primary.ctx -u key.pub -r key.priv -c key.ctx
tpm2_readpublic -Q -c key.ctx -f pem -o public.pem
tpm2_flushcontext -t
```

`-C o` selects the owner hierarchy; `-C e` selects endorsement. The primary key
is derived from a seed inside the TPM. The P-256 child is created with the
`sign` attribute and an ECDSA/SHA-256 scheme. The `fixedtpm` and `fixedparent`
attributes mean the key cannot be moved to a different TPM or parent.

`key.ctx` is temporary: the wrapper loads the key only long enough to export
`public.pem`. Note that `tpm2_exportpublic` does not exist in tpm2-tools 5.x —
the correct command is `tpm2_readpublic -f pem`.

The flushes matter. A TPM has a small number of transient object slots; a
fresh flush before each load keeps the flow working on both real chips and
constrained devices.

With `--pcrs`, `init` adds two commands before `tpm2_create`:

```text
tpm2_createpolicy --policy-pcr -l sha256:0,1,2 -L policy.dat
tpm2_create ... -a sign|fixedtpm|fixedparent|sensitivedataorigin|adminwithpolicy \
                -L policy.dat -u key.pub -r key.priv
```

`policy.dat` freezes the PCR values present at `init`. `adminwithpolicy` makes
that policy the key's authorization path instead of a user PIN.

### `sign` — hash outside, sign inside

Python streams the file through SHA-256 and writes the 32-byte digest to a
temporary file. Then:

```text
tpm2_load -Q -C primary.ctx -u key.pub -r key.priv -c key.ctx
tpm2_sign -Q -c key.ctx -g sha256 -d -f plain -o sig.bin digest.bin
```

`-d` says the input file is already a digest, so the TPM does not hash it
again. `-f plain` gives the plain ECDSA signature; for P-256 in tpm2-tools 5.7
that output is ASN.1 DER (71 bytes starting with `30 45`), which OpenSSL and
`cryptography` accept directly.

For a PCR-bound key, the wrapper adds a policy session:

```text
tpm2_flushcontext -l
tpm2_startauthsession --policy-session -S session.ctx
tpm2_policypcr -S session.ctx -l sha256:0,1,2
tpm2_sign -Q -c key.ctx -g sha256 -d -f plain \
          -p session:session.ctx -o sig.bin digest.bin
tpm2_flushcontext -l
```

`tpm2_policypcr` computes the policy digest from the *current* PCRs. If any
selected PCR changed since `init`, the session cannot authorize the key and
`tpm2_sign` fails. The session is flushed in a `finally` block so failed signs
do not leak handles.

ECDSA uses a fresh random nonce per signature, so signing the same file twice
produces different but equally valid signatures. The tests check this.

### `verify` — public key only

```python
public_key = serialization.load_pem_public_key(pub_path.read_bytes())
digest = sha256_file(file_path)
public_key.verify(sig, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
```

`Prehashed(SHA256)` tells `cryptography` that the bytes are a digest, not a
message, so it does not hash twice. No `tpm2-*` command appears in this code
path; a test sets a deliberately invalid `TPM2TOOLS_TCTI` and verification
still succeeds.

### `tamper-demo` — prove integrity

It copies the signed file, flips byte 0 with XOR `0x01`, and verifies the
original signature against the copy. Verification must fail: a one-byte edit
destroys the signature.

---

## 6. Demo output

```text
$ bash scripts/demo.sh
swtpm ready (TPM2TOOLS_TCTI=swtpm:host=127.0.0.1,port=2321)
=== 1. init: create the key inside the TPM ===
Initialized P-256 signing key under TPM hierarchy 'o'.
Artifacts in /home/asaad/Projects/siliconsig/.siliconsig-demo:
  /home/asaad/Projects/siliconsig/.siliconsig-demo/primary.ctx
  /home/asaad/Projects/siliconsig/.siliconsig-demo/key.pub
  /home/asaad/Projects/siliconsig/.siliconsig-demo/key.priv
  /home/asaad/Projects/siliconsig/.siliconsig-demo/public.pem
Keep key.priv and primary.ctx: only your TPM can load them.
Share public.pem freely.

=== 2. sign: hash the file, sign the digest inside the TPM ===
Signed demo/sample.txt -> demo/sample.txt.sig

=== 3. verify: public key only, no TPM needed ===
VALID: demo/sample.txt.sig matches demo/sample.txt

=== 4. tamper-demo: one byte changes, verification fails ===
Tampered copy: demo/sample.tampered.txt (flipped byte 0)
Verifying the original signature against the tampered copy...
INVALID: the one-byte change was detected.
tamper-demo: OK (verification correctly failed)

Demo complete.
```

The run above used the local swtpm simulator through tpm2-tools 5.7 and
Python 3.14. Your paths will differ if you run it from another directory.
Set `TPM2TOOLS_TCTI=device:/dev/tpmrm0` to run the same demo on real hardware.

---

## 7. Tests

```bash
python3 -m pytest -q
```

The suite starts its own swtpm on a free port, so it is self-contained.
The verification-only test runs even without `tpm2-tools` or `swtpm`.
Use `SILICONSIG_TEST_TCTI=device:/dev/tpmrm0` to test real hardware instead.

---

## 8. Limitations and threat model

These are honest scope limits, useful when defending the project:

- **Default key has empty authorization.** Without `--pin` or `--pcrs`, anyone
  who can open the TPM can use it to sign. Use one of those flags for a
  protected key.
- **The TPM protects the key, not the signing decision.** Malware on the signing
  machine can still ask the TPM to sign a bad file. A PIN adds a secret; a PCR
  policy ties signing to measured-boot state. They cannot be combined here.
- **Public key distribution is out of scope.** This project proves integrity,
  not identity. A real system would bind `public.pem` to an X.509 certificate
  or a trusted registry.
- **No timestamp or anti-replay.** A valid signature stays valid forever. Add
  signed timestamps or a serial number if freshness matters.
- **File hashing is streamed**, so memory use stays constant for large files.

---

## 9. Binary and Linux packages

### Standalone binary

```bash
bash scripts/build_binary.sh
./dist/siliconsig --version
```

PyInstaller bundles Python and `cryptography` into one executable. It does
**not** bundle `tpm2-tools`; those must be installed on the target machine.

### Package targets

| Target | Files | Build |
| --- | --- | --- |
| Debian / Ubuntu APT | `workspace-for-asaad/debian-ya9a` | `.deb` from the GitHub release, published by `.github/workflows/cloudsmith.yml` |
| Debian / Ubuntu direct | `packaging/deb/build_deb.sh` | `bash packaging/deb/build_deb.sh` |
| Fedora / RHEL Copr | `packaging/rpm/siliconsig.spec` | Built from the GitHub source tag on Fedora Copr |
| Arch / pacman | `packaging/aur/PKGBUILD` | Deferred until AUR account registration is available |

The Cloudsmith repository is shared with Baklava Shell. The Debian script can
also be built and inspected on any Debian-based system. Fedora Copr builds the
RPM through a Fedora build environment. An RPM from Copr is not an Arch/pacman
package; Arch support should use a real pacman repository or AUR package
instead.

### Fedora Copr

Create a Fedora Copr project, select a supported Fedora/EPEL release, and set
its source type to **SCM (Git)** with this repository. Use the RPM spec as
`packaging/rpm/siliconsig.spec` and build a release tag such as `v0.1.0`.
Fedora users can then enable the project and install:

```bash
dnf copr enable asaadzx/siliconsig
dnf install siliconsig
```

Copr publishing is separate from the GitHub Actions release workflow. It
requires a Copr account and API credentials, and the exact `dnf` username may
be the owner name configured in Copr.

---

## License

MIT. See [LICENSE](LICENSE).
