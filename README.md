# SHA-256 Length-Extension Demonstration

This repository is a technical demo for a C&NS assignment showing the **length-extension property** of SHA-256 (Merkle-Damgard construction).

## What This Repo Contains

- `length_extension_attack.py`: Pure-Python SHA-256 internals + step-by-step length-extension demonstration.
- `openssl_verify.sh`: Independent OpenSSL-based verification script for a fixed test vector.
- `report.md`: Detailed write-up and explanation.
- `references.txt`: Reference links used for the assignment.

## Requirements

- Python 3
- OpenSSL
- `xxd` (usually available with Vim/common Linux packages)

## How to Run

1. Run the Python demo first:

```bash
python3 length_extension_attack.py
```

2. Copy these exported values from the Python output:
- `ORIGINAL_MSG_HEX`
- `PADDING_HEX`
- `EXTENSION_HEX`
- `EXTENDED_HASH`

3. Open `openssl_verify.sh` and replace:
- `ORIGINAL_MSG_HEX="..."`
- `PADDING_HEX="..."`
- `EXTENSION_HEX="..."`
- `PYTHON_EXTENDED_HASH="..."`

4. Run OpenSSL verification:

```bash
bash openssl_verify.sh
```

## What You Should See

1. Running `length_extension_attack.py` prints:
- The known original hash + known original length.
- Extracted SHA-256 internal state registers.
- Reconstructed MD padding details.
- A forged/extended hash.
- A final verification line where the forged hash matches `hashlib`.
- Success marker: `MATH VERIFIED! Equivalent behavior matched independently.`

2. Running `openssl_verify.sh` prints:
- Hardcoded original/padding/extension hex inputs.
- OpenSSL-computed SHA-256 for the combined payload.
- Success marker: `Mathematical proof achieved. Property confirmed!`

## Notes

- Intended workflow: run `length_extension_attack.py`, then paste its exported values into `openssl_verify.sh` for independent verification.
- If you skip the paste step, `openssl_verify.sh` verifies only its currently hardcoded example.
