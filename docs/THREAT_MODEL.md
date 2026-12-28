# Threat model

## Assets

1. The P-256 private signing key.
2. The integrity of files signed with that key.
3. `public.pem`, which must be distributed unchanged.

## Trust boundaries

| Boundary | Crossing |
| --- | --- |
| TPM / host | Only public data and TPM-encrypted blobs leave the chip. |
| Signing machine / verifier | File, signature and public key are sent in the clear. |
| State directory / other users | `primary.ctx` and `key.priv` are mode `0600` and TPM-bound. |

## Adversaries and mitigations

| Adversary | Attack | Mitigation |
| --- | --- | --- |
| Disk thief | Copy `key.priv` | Blob is sealed by the primary key; useless on another TPM. |
| Network attacker | Change the file in transit | Signature verification fails. |
| Network attacker | Replace the public key | Out of scope: bind the key to a certificate or trusted registry. |
| Local unprivileged user | Sign using your key | State files are `0600`; with a PIN, a second secret is required. |
| Local privileged attacker | Ask the TPM to sign | A PIN adds a secret; a PCR policy requires measured-boot state. Root remains powerful. |
| Boot-kit attacker | Change the measured boot chain | PCR-bound key refuses to sign when selected PCRs differ. |
| Replay attacker | Reuse an old valid signature | Out of scope: no timestamp or serial number yet. |

## Residual risks

- With no PIN or PCR policy (the default), any process running as your user can
  request a signature. Use `--pin` for a secret or `--pcrs` for measured-boot
  binding.
- Combining PIN and PCR protection requires a policy session that satisfies
  both `PolicyAuthValue` and `PolicyPCR`. Use `init --pin --pcrs`; do not pass
  `--pin VALUE` on the command line.
- A PIN passed as `--pin VALUE` is visible in the process list. Use `--pin`
  with no value to be prompted, or set `SILICONSIG_PIN` in the environment.
- The tool proves integrity relative to a key, not the identity of the signer.
- A TPM reset loses the key. Back up `public.pem` and re-run `init` when needed;
  the private key is deliberately not exportable.
