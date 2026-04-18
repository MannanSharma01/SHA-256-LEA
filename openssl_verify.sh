#!/usr/bin/env bash
# =============================================================================
#  OpenSSL Verification of the Length-Extension Property on SHA-256
# =============================================================================
#
#  PURPOSE
#  -------
#  This script independently verifies the length-extension property using
#  standard OpenSSL's SHA-256 implementation. It proves that the newly extended
#  hash computed mathematically by our Python script perfectly matches standard 
#  OpenSSL hash operations when identically feeding it the extended full dataset.
#
#  HOW IT WORKS
#  ------------
#  1. We accept the hex values for `original_message`, `md_padding`, and `extension message`.
#  2. We construct the full payload identically: (original_message ‖ padding ‖ extension-msg)
#  3. We compare the returned value from `openssl dgst -sha256` matching it successfully
#     against the precompiled `EXTENDED_HASH` proving the mathematical trick.
#
#  USAGE
#  -----
#      bash openssl_verify.sh
#
#  REQUIREMENTS
#  ------------
#      - OpenSSL 
#      - xxd
#
# =============================================================================

echo "=============================================================================="
echo "  OpenSSL Verification of Length-Extension Property on SHA-256"
echo "=============================================================================="
echo ""

# The explicit outputs matched mathematically from Python Execution
ORIGINAL_MSG_HEX="5468697320697320736f6d6520696d706f7274616e74206f726967696e6174696e67206461746120776520444f204e4f5420686176652061636365737320746f206c617465722e"
PADDING_HEX="800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000238"
EXTENSION_HEX="205765206861766520636f72726563746c79206d617468656d61746963616c6c7920617070656e646564207468697320776974686f757420746865206f726967696e616c207465787421"

PYTHON_EXTENDED_HASH="6048b5bc128bb643c868d7b3fc0854223a7aa9770ef9c18a5da04278130c921b"

echo "  Loaded Inputs Extracted During Attack Execution:"
echo "    ORIGINAL DATA     (hex) = ${ORIGINAL_MSG_HEX}"
echo "    MD-PADDING        (hex) = ${PADDING_HEX}"
echo "    EXTENSION PAYLOAD (hex) = ${EXTENSION_HEX}"
echo "    Pre-Compiled Hash       = ${PYTHON_EXTENDED_HASH}"
echo ""

echo "──────────────────────────────────────────────────────────────────────────────"
echo "  STEP 1: Computing Expected Verification Hash with OpenSSL directly"
echo "──────────────────────────────────────────────────────────────────────────────"
echo ""

FULL_PAYLOAD_HEX="${ORIGINAL_MSG_HEX}${PADDING_HEX}${EXTENSION_HEX}"

# Convert purely to raw binary via xxd, feed to openssl raw hashing module
OPENSSL_HONEST_HASH=$(echo -n "${FULL_PAYLOAD_HEX}" | xxd -r -p | openssl dgst -sha256 | awk '{print $NF}')

echo "  Full Expected Hash Match: ${OPENSSL_HONEST_HASH}"
echo ""

echo "──────────────────────────────────────────────────────────────────────────────"
echo "  STEP 2: Conclusion"
echo "──────────────────────────────────────────────────────────────────────────────"
echo ""

if [ "${PYTHON_EXTENDED_HASH}" = "${OPENSSL_HONEST_HASH}" ]; then
    echo "Mathematical proof achieved. Property confirmed!"
    
else
    echo "      FAILURE — Logic differing!"
    echo "      Python Extended Hash:  ${PYTHON_EXTENDED_HASH}"
    echo "      OpenSSL Regular Hash:  ${OPENSSL_HONEST_HASH}"
    exit 1
fi
