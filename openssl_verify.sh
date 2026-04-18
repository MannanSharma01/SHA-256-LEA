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
ORIGINAL_MSG_HEX="45617274682069732073706865726963616c2e"
PADDING_HEX="800000000000000000000000000000000000000000000000000000000000000000000000000000000000000098"
EXTENSION_HEX="2042757420736f6d652070656f706c6520736179206974277320666c61742e"

PYTHON_EXTENDED_HASH="9b9cbc54748a545c33336d3a230e01dcb2a02f896c243b9ea71dc3199088b6a2"

# Whatever data needs to be put above, I've made the python script explictly output it in the end. So
# directly copy from there, and paste here.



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
