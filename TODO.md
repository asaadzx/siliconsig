# TODO

- Replace `tpm2-tools` subprocess calls in `siliconsig/tpm.py` with direct TPM 2.0
  communication, removing the external `tpm2-tools` runtime dependency and
  enabling combined PIN + PCR key policies (`TPM2_PolicyAuthValue` +
  `TPM2_PolicyPCR`).
- Expand cross-platform packaging to Winget (Windows), Homebrew (macOS and
  Linux), and Nix, so the TPM-free `verify` workflow installs easily alongside
  PyPI, APT, and RPM.
