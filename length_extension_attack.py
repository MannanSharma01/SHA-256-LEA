#!/usr/bin/env python3
"""
===============================================================================
 LENGTH-EXTENSION ATTACK ON SHA-256  (Merkle-Damgård Hash Function)
===============================================================================

 WHAT THIS SCRIPT DOES
 ---------------------
 This script fundamentally demonstrates the *length-extension property* (often
 called the length-extension attack) on SHA-256. SHA-256 is built purely upon 
 the Merkle-Damgård (MD) construction.

 SCENARIO
 --------
 Suppose there is an `original_data` of a known length. We are given its
 SHA-256 hash, but we do NOT know (or do not have access to) the data itself.

    original_hash  = SHA-256(original_data)
    len(original_data) is known to us.

 Using JUST the `original_hash` and the `length`, we can compute a perfectly 
 valid new hash for a mathematically extended piece of data:

    extended_hash  = SHA-256(original_data || padding || extension)

 The "padding" here represents the exact bits that SHA-256
 internally append to the `original_data` during normal operation to make 
 its total length a multiple of the chunk size.

 WHY THIS WORKS (in brief)
 -------------------------
 1. SHA-256 processes input data iteratively in chunks of 64 bytes (512 bits).
 2. After processing the very last chunk (which inherently includes the 'MD padding'
    for the original data), the hash algorithm produces a 256-bit internal state.
 3. For SHA-256, this internal state IS simply the output, i.e., the final hash digest.
 
 Thus, the hash digest we are given *literally is* the internal state of the
 hash function after processing `(original_data || padding)`. We can grab this
 state, load it into a custom SHA-256 algorithm, and "continue" hashing 
 our own appended `extension` data without ever needing the `original_data`.

 IMPLEMENTATION NOTES
 --------------------
 • We implement the core SHA-256 compression function purely in Python. This
   allows us to "initialize" the hash engine using an arbitrary internal state
   extracted from a prior hash.
 • The code is intentionally verbose and deeply commented for educational clarity.
 • We verify absolute correctness by comparing our resumed "len-extended" hash
   against a full standard hash computed over the entirely joined string using 
   Python's built-in `hashlib`.

===============================================================================
"""

import struct
import hashlib
import binascii


# =============================================================================
#  SECTION 1:  SHA-256 CONSTANTS AND COMPRESSION FUNCTION (Pure Python)
# =============================================================================
#
#  SHA-256 uses:
#    • 8 initial hash values (H0–H7), derived from the fractional parts of the
#      square roots of the first 8 primes.
#    • 64 round constants (K0–K63), derived from the fractional parts of the
#      cube roots of the first 64 primes.
#
#  We need the compression function here so we can feed our extending payload
#  into a SHA-256 computation that starts from an ARBITRARY internal state [I.e., decide
#  what "initial-vector" will be used by the hash-function]
#  (which will be the state we directly pluck from our given hash).  
# =============================================================================

# --- 64 round constants (§4.2.2 of FIPS 180-4) ---
K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]

# --- Initial hash values for standard SHA-256 (§5.3.3 of FIPS 180-4) ---
# (Only used by our verification function, not the length-extension attack)

# This is the 'initial-vector' [initial '256 bit' 'internal-state', which the SHA-256 hash-function
# starts with]

H_INIT = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]


def _right_rotate(value, amount):
    """Right-rotate a 32-bit integer 'value' by `amount` bits."""
    return ((value >> amount) | (value << (32 - amount))) & 0xFFFFFFFF

# [0xFFFFFFFF => this is a particular number written in 'hexadecimal encoding'. The 'binary-encoding' of this
# number is 'thirty-two 1s'.]


def sha256_compress(state, block):
    """
    Core algorithm: SHA-256 compression function.

    It fundamentally processes ONE 512-bit (64-byte) chunk of data and 
    mathematically updates the hash state variables.

    Parameters
    ----------
    state : list of 8 ints
        The current internal state (which is 256 bits)
        [H0, H1, H2, ..., H7], each being a 32-bit int.

    block : bytes
        Exactly 64 bytes (512 bits) of message data to be mixed in.

    Returns
    -------
    list of 8 ints
        The newly updated 256-bit hash state after processing this block.
    """
    assert len(block) == 64, f"Block must be 64 bytes, got {len(block)}"

    # ---- Step 1: Parse block into sixteen 32-bit big-endian words (W[0] to W[15]) ----
    W = list(struct.unpack('>16L', block))

    # ---- Step 2: Expand the 16 words into the full 64-word message schedule ----
    # 
    # Formula used: W[i] = σ1(W[i-2]) + W[i-7] + σ0(W[i-15]) + W[i-16]
    for i in range(16, 64):
        s0 = (_right_rotate(W[i-15], 7) ^
              _right_rotate(W[i-15], 18) ^
              (W[i-15] >> 3))
        s1 = (_right_rotate(W[i-2], 17) ^
              _right_rotate(W[i-2], 19) ^
              (W[i-2] >> 10))
        W.append((W[i-16] + s0 + W[i-7] + s1) & 0xFFFFFFFF)

    # ---- Step 3: Initialize the eight working variables (a-h) from the current state ----
    a, b, c, d, e, f, g, h = state

    # ---- Step 4: Perform 64 rounds of non-linear state mixing ----
    for i in range(64):
        # Sigma 1 function
        S1 = (_right_rotate(e, 6) ^ _right_rotate(e, 11) ^ _right_rotate(e, 25))
        # Choose function
        ch = (e & f) ^ ((~e) & g)
        temp1 = (h + S1 + ch + K[i] + W[i]) & 0xFFFFFFFF

        # Sigma 0 function
        S0 = (_right_rotate(a, 2) ^ _right_rotate(a, 13) ^ _right_rotate(a, 22))
        # Majority function
        maj = (a & b) ^ (a & c) ^ (b & c)
        temp2 = (S0 + maj) & 0xFFFFFFFF

        # Shift working variables
        h = g
        g = f
        f = e
        e = (d + temp1) & 0xFFFFFFFF
        d = c
        c = b
        b = a
        a = (temp1 + temp2) & 0xFFFFFFFF

    # ---- Step 5: Add the compressed chunk results back modifying original state ----
    new_state = [
        (state[0] + a) & 0xFFFFFFFF,
        (state[1] + b) & 0xFFFFFFFF,
        (state[2] + c) & 0xFFFFFFFF,
        (state[3] + d) & 0xFFFFFFFF,
        (state[4] + e) & 0xFFFFFFFF,
        (state[5] + f) & 0xFFFFFFFF,
        (state[6] + g) & 0xFFFFFFFF,
        (state[7] + h) & 0xFFFFFFFF,
    ]
    return new_state


# =============================================================================
#  SECTION 2:  SHA-256 (FULL HASH — purely for verification clarity)
# =============================================================================

def sha256_full(data):
    """
    Compute exactly a standalone correct SHA-256 hash using purely Python logic.

    This behaves identically to `hashlib.sha256(data).digest()`. 
    We use it merely as proof that our mathematical logic is 100% standard.
    This function is NOT used to execute the length-extension attack itself.
    """
    msg = bytearray(data)
    length_bits = len(data) * 8

    # --- SHA-256 Padding ---
    msg.append(0x80)                                # Append '1' bit
    while len(msg) % 64 != 56:                      # Apply '0' padding 
        msg.append(0x00)
    msg += struct.pack('>Q', length_bits)           # Append 64-bit length int

    # --- Compression Loop ---
    state = list(H_INIT)
    for i in range(0, len(msg), 64):
        block = bytes(msg[i:i+64])
        state = sha256_compress(state, block)

    return struct.pack('>8L', *state)


# =============================================================================
#  SECTION 3:  MD-PADDING GENERATION FUNCTION
# =============================================================================
#
#  To cleanly append extension data, we logically replicate the padding
#  the original algorithm used when processing `original_data`. This exact 
#  padding bridges the original logic and our extension block.
# =============================================================================

def md_padding(message_length_bytes):
    """
    Computes the exact Merkle-Damgård padding for a message of given length.

    SHA-256 padding strictly involves (FIPS 180-4, §5.1.1):
      1. Appending a single byte `0x80`.
      2. Appending zero-bytes (`0x00`) until total length (in bytes) modulo 64
        (64 bytes is the block-length, r = 64 bytes) equals 56.
      3. Appending the total original data length represented as an '8-byte' 
         big-endian integer representing bits.

    Parameters
    ----------
    message_length_bytes : int
        The total byte size of the origin data before any hashing occurred.

    Returns
    -------
    bytes
        The exact sequence of padding bytes appended by SHA-256.
    """
    length_bits = message_length_bytes * 8                
    
    pad = b'\x80'    # 0b10000000                                  
    pad += b'\x00' * ((56 - (message_length_bytes + 1) % 64) % 64)
    pad += struct.pack('>Q', length_bits)

    return pad


# =============================================================================
#  SECTION 4:  INITIAL STATE EXTRACTION 
# =============================================================================
# 
#  Because MD-construction hashes are strictly sequential, the final output
#  hash explicitly reveals the exact 256-bit internal state configuration
#  reached after churning through the `original_data` + `padding`.
# =============================================================================

def extract_state_from_hash(hash_hex):
    """
    Extracts the 8 x 32-bit SHA-256 registers directly out of a hex string.
    I.e., given in 'hexadecimal' format a hash-digest (which is nothing but a 256 bit (32 byte)
    internal-state only),
    this function represents this hex-string in (8 x 32 bit) format and returns it (the particualr
    internal-state).

    Parameters
    ----------
    hash_hex : str
        Examples length: 64 hexadecimal characters
        [1 character in the 'hexadecimal number system' <=> 8 characters (bits) in the 'binary number system']

    Returns
    -------
    list of 8 ints
        The perfectly loaded internal state [H0..H7] to continue hashing from.
    """
    digest_bytes = binascii.unhexlify(hash_hex)
    return list(struct.unpack('>8L', digest_bytes))


# =============================================================================
#  SECTION 5:  RESUMING SHA-256 
# =============================================================================

def sha256_continue(state, processed_byte_count, extension):
    """
    Continues standard SHA-256 hashing taking an arbitrary initial internal
    state INSTEAD OF the standard 'H_INIT'.

    This is the exact point of the length-extension property execution.

    Parameters
    ----------
    state : list of 8 ints
        The internal register state (H0..H7) gathered from prior knowledge.
    processed_byte_count : int
        The total count of bytes processed by the algorithm so far.
        This must perfectly incorporate BOTH the original data 
        AND the padding footprint. [As it strictly accounts for completed blocks, 
        this byte size must be a neat multiple of 64].
    extension : bytes
        The attacker's arbitrary bytes that are to be joined into the payload.

    Returns
    -------
    str
        The length-extended valid hex hash.
    """
    # Create the extending sequence
    msg = bytearray(extension)
    
    # We must formulate new standard SHA-256 padding for this extending string.
    # However, the trailing bit length must now account for EVERYTHING that mathematically has ever 
    # passed through the hash functions: Processed data size + new extension size.
    total_lifetime_bits = (processed_byte_count + len(extension)) * 8

    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0x00)
    msg += struct.pack('>Q', total_lifetime_bits)

    # Begin the hash processing loop exactly from our injected state!
    current_state = list(state)
    for i in range(0, len(msg), 64):
        block = bytes(msg[i:i+64])
        current_state = sha256_compress(current_state, block)

    # Spit out our newly completed hash string
    return binascii.hexlify(struct.pack('>8L', *current_state)).decode()


# =============================================================================
#  SECTION 6:  PURE EXECUTION DEMONSTRATION 
# =============================================================================

def demonstrate_attack():
    """
    Walks step-by-step through a Length Extension Attack utilizing the functions above.
    """
    print("=" * 80)
    print("  LENGTH-EXTENSION PROPERTY DEMONSTRATION ON SHA-256")
    print("=" * 80)
    print()

    # -------------------------------------------------------------------------
    #  STEP 0:  Establish the scenario constraints.
    # -------------------------------------------------------------------------

    # The `original_data` could be any dataset. We pretend we don't have access to this later.
    original_data = b"Earth is spherical."

    # Using basic information about `original_data`
    original_length_bytes = len(original_data)
    original_hash  = hashlib.sha256(original_data).hexdigest()

    # The payload we wish to mathematically string onto the dataset safely
    extension = b" But some people say it's flat."

    print("─" * 80)
    print("  STEP 0: Context Data We \"Know\"")
    print("─" * 80)
    print()
    print(f"  Length of Original Data : {original_length_bytes} bytes")
    print(f"  Original Data Hash      : {original_hash}")
    print(f"  Extension to append     : '{extension.decode()}'")
    print()

    # -------------------------------------------------------------------------
    #  STEP 1:  Extract internals
    # -------------------------------------------------------------------------
    # The given original_hash is simply the dumped version of 8 internal state registers.
    
    internal_state = extract_state_from_hash(original_hash)

    print("─" * 80)
    print("  STEP 1: This hash-digest is nothing but an 'internal-state'. Represent it in a suitable format.")
    print("─" * 80)
    print()
    print("  Extracted registers:")
    for i, s in enumerate(internal_state):
        print(f"    H[{i}] = 0x{s:08x}")
    print()

    # -------------------------------------------------------------------------
    #  STEP 2:  Determine previous padding boundary
    # -------------------------------------------------------------------------
    # When the original SHA-256 ran mathematically on `original_data`, it forcefully 
    # applied structural padding to the ending bits. To append flawlessly, we must bridge 
    # that padding.

    previous_padding = md_padding(original_length_bytes)
    
    total_processed_bytes = original_length_bytes + len(previous_padding)

    print("─" * 80)
    print("  STEP 2: Compute Structural MD Padding Bridge")
    print("─" * 80)
    print()
    print(f"  Padding on original message       : {len(previous_padding)} bytes")
    print(f"  Total processed previous bytes    : {total_processed_bytes} bytes")
    print(f"  64-byte 'block - structural check : Modulo is exactly {(total_processed_bytes) % 64}")
    print()

    # -------------------------------------------------------------------------
    #  STEP 3:  Continue hashing our extended payload from the known state
    # -------------------------------------------------------------------------
    
    extended_hash = sha256_continue(internal_state, total_processed_bytes, extension)

    # Let's mathematically view what the target "payload" truly looks like byte for byte.
    full_forged_payload = original_data + previous_padding + extension

    print("─" * 80)
    print("  STEP 3: Perform Length Extension Hash Resuming")
    print("─" * 80)
    print()
    print(f"  We now possess a mathematically correct hash for (orig-msg + orig-msg-padding + exten-msg)!")
    print(f"  Hash for (orig-msg + orig-msg-padding + exten-msg) (aka. 'full-forged-payload') : {extended_hash}")
    print()


    # -------------------------------------------------------------------------
    #  STEP 4:  Execute verification check showing equivalent reality
    # -------------------------------------------------------------------------
    # If the mathematical operations hold truth, our `extended_hash` should identically
    # match standard hashing logic hashing the ENTIRE sequence simultaneously.

    print("─" * 80)
    print("  STEP 4: Verification")
    print("─" * 80)
    print()
    
    honest_standard_hash = hashlib.sha256(full_forged_payload).hexdigest()
    
    print(f"  Generated Hash for 'full-forged-payload'      : {extended_hash}")
    print(f"  Hashlib of Expected Match      : {honest_standard_hash}")
    print()
    
    if extended_hash == honest_standard_hash:
        print("  ================================================================")
        print("    MATH VERIFIED! Equivalent behavior matched independently.")
        print("  ================================================================")
    else:
        print("  MATH FAILED! Logic differs.")

    print()

    # -------------------------------------------------------------------------
    #  STEP 5:  Output Data For Bash OpenSSL test
    # -------------------------------------------------------------------------
    print("─" * 80)
    print("  EXPORT DATA FOR OPENSSL VERIFICATION")
    print("─" * 80)
    print()
    print("  Below are identical values output to be verified using openssl_verify.sh :")
    print()
    print(f"  ORIGINAL_MSG_HEX=\"{binascii.hexlify(original_data).decode()}\"")
    print(f"  PADDING_HEX=\"{binascii.hexlify(previous_padding).decode()}\"")
    print(f"  EXTENSION_HEX=\"{binascii.hexlify(extension).decode()}\"")
    print()
    print(f"  EXTENDED_HASH=\"{extended_hash}\"")
    print()
    
    return extended_hash == honest_standard_hash

if __name__ == "__main__":
    success = demonstrate_attack()
    exit(0 if success else 1)
