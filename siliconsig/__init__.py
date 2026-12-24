"""SiliconSig: TPM 2.0-backed digital signatures with offline verification."""

__version__ = "0.2.1"

# PCRs 0-7 cover core measured-boot state on typical Linux systems.
DEFAULT_PCRS = "sha256:0,1,2,3,4,5,6,7"
