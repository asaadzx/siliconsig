# Contributing

## Setup

```bash
sudo apt install tpm2-tools swtpm
python3 -m venv .venv
source .venv/bin/activate
pip install -e . pytest ruff build pyinstaller
```

No TPM device is needed: the tests start their own swtpm. To test real
hardware instead:

```bash
export SILICONSIG_TEST_TCTI=device:/dev/tpmrm0
```

## Checks

Run these before opening a pull request:

```bash
ruff check siliconsig tests
ruff format --check siliconsig tests
python -m pytest -q
```

## Manual demo

```bash
bash scripts/demo.sh
```

## Build the standalone binary

```bash
bash scripts/build_binary.sh
./dist/siliconsig --version
```

## Design rules

- Only `siliconsig/tpm.py` may call `tpm2-tools`.
- `verify` must never import or call anything in `tpm.py`.
- Keep the plaintext private key inside the TPM. Never write it to a file.
- Add a test for every change in signing, verification, or key handling.
