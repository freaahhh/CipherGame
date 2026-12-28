"""
des_core.py - DES (Data Encryption Standard) implemented from scratch.

Bits are stored as strings of '0' and '1' (e.g. "0110...") so every step can be
printed and checked by eye. Bit positions in the DES tables start at 1, so table
value 58 means "take bit number 58" -> Python index 57.

DES overview (one 64-bit block):
    KEY SCHEDULE (done once per key)
        64-bit key --PC-1--> 56 bits --split--> C0 (28) | D0 (28)
        for round i = 1..16:
            Ci = left_shift(Ci-1, SHIFTS[i]),  Di = left_shift(Di-1, SHIFTS[i])
            Ki = PC-2(Ci + Di)  -> 48-bit subkey
    ENCRYPTION
        block --IP--> L0 (32) | R0 (32)
        for round i = 1..16:
            Li = Ri-1
            Ri = Li-1 XOR f(Ri-1, Ki)
        output = FP(R16 + L16)          <- note the final swap
    f(R, K):
        E(R) (32 -> 48 bits)  XOR  K  -> 8 groups of 6 bits
        each group -> S-box -> 4 bits  (48 -> 32 bits)
        P permutation (32 bits)
    DECRYPTION = the same process with subkeys in reverse order (K16 ... K1).
"""

import os

# ---------------------------------------------------------------------------
# DES standard tables (FIPS 46-3)
# ---------------------------------------------------------------------------

# Initial Permutation
IP = [58, 50, 42, 34, 26, 18, 10, 2,
      60, 52, 44, 36, 28, 20, 12, 4,
      62, 54, 46, 38, 30, 22, 14, 6,
      64, 56, 48, 40, 32, 24, 16, 8,
      57, 49, 41, 33, 25, 17, 9, 1,
      59, 51, 43, 35, 27, 19, 11, 3,
      61, 53, 45, 37, 29, 21, 13, 5,
      63, 55, 47, 39, 31, 23, 15, 7]

# Final Permutation (inverse of IP)
FP = [40, 8, 48, 16, 56, 24, 64, 32,
      39, 7, 47, 15, 55, 23, 63, 31,
      38, 6, 46, 14, 54, 22, 62, 30,
      37, 5, 45, 13, 53, 21, 61, 29,
      36, 4, 44, 12, 52, 20, 60, 28,
      35, 3, 43, 11, 51, 19, 59, 27,
      34, 2, 42, 10, 50, 18, 58, 26,
      33, 1, 41, 9, 49, 17, 57, 25]

# Expansion: 32 -> 48 bits (some bits are used twice)
E = [32, 1, 2, 3, 4, 5,
     4, 5, 6, 7, 8, 9,
     8, 9, 10, 11, 12, 13,
     12, 13, 14, 15, 16, 17,
     16, 17, 18, 19, 20, 21,
     20, 21, 22, 23, 24, 25,
     24, 25, 26, 27, 28, 29,
     28, 29, 30, 31, 32, 1]

# Permutation P applied after the S-boxes (32 bits)
P = [16, 7, 20, 21, 29, 12, 28, 17,
     1, 15, 23, 26, 5, 18, 31, 10,
     2, 8, 24, 14, 32, 27, 3, 9,
     19, 13, 30, 6, 22, 11, 4, 25]

# Permuted Choice 1: 64-bit key -> 56 bits (drops parity bits 8,16,...,64)
PC1 = [57, 49, 41, 33, 25, 17, 9,
       1, 58, 50, 42, 34, 26, 18,
       10, 2, 59, 51, 43, 35, 27,
       19, 11, 3, 60, 52, 44, 36,
       63, 55, 47, 39, 31, 23, 15,
       7, 62, 54, 46, 38, 30, 22,
       14, 6, 61, 53, 45, 37, 29,
       21, 13, 5, 28, 20, 12, 4]

# Permuted Choice 2: 56 bits (C+D) -> 48-bit subkey
PC2 = [14, 17, 11, 24, 1, 5,
       3, 28, 15, 6, 21, 10,
       23, 19, 12, 4, 26, 8,
       16, 7, 27, 20, 13, 2,
       41, 52, 31, 37, 47, 55,
       30, 40, 51, 45, 33, 48,
       44, 49, 39, 56, 34, 53,
       46, 42, 50, 36, 29, 32]

# Number of left circular shifts for rounds 1..16
SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

# The 8 S-boxes. Each has 4 rows x 16 columns of 4-bit values (0..15).
S_BOXES = [
    # S1
    [[14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
     [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
     [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
     [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13]],
    # S2
    [[15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
     [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
     [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
     [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9]],
    # S3
    [[10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
     [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
     [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
     [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12]],
    # S4
    [[7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
     [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
     [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
     [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14]],
    # S5
    [[2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
     [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
     [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
     [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3]],
    # S6
    [[12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
     [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
     [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
     [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13]],
    # S7
    [[4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
     [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
     [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
     [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12]],
    # S8
    [[13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
     [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
     [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
     [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11]],
]


# ---------------------------------------------------------------------------
# Bit helpers
# ---------------------------------------------------------------------------

def bytes_to_bits(data):
    """b'AB' -> '0100000101000010' (8 bits per byte)."""
    return "".join(format(byte, "08b") for byte in data)


def bits_to_bytes(bits):
    """'0100000101000010' -> b'AB'."""
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))


def bits_to_hex(bits):
    """Binary string -> uppercase hex string (4 bits per hex digit)."""
    return "".join(format(int(bits[i:i + 4], 2), "X") for i in range(0, len(bits), 4))


def hex_to_bits(hex_str):
    return "".join(format(int(h, 16), "04b") for h in hex_str)


def permute(bits, table):
    """Reorder bits by a DES table. Output bit i = input bit table[i] (1-based)."""
    return "".join(bits[pos - 1] for pos in table)


def xor(a, b):
    """Bitwise XOR of two equal-length binary strings."""
    return "".join("0" if x == y else "1" for x, y in zip(a, b))


def left_shift(bits, n):
    """Circular left shift: bits that fall off the left come back on the right."""
    return bits[n:] + bits[:n]


# ---------------------------------------------------------------------------
# Key schedule
# ---------------------------------------------------------------------------

def generate_key():
    """Random 64-bit (8-byte) DES key."""
    return os.urandom(8)


def generate_subkeys(key):
    """
    Build the 16 round subkeys (48 bits each) from an 8-byte key.

    1. PC-1: 64 -> 56 bits (every 8th bit is a parity bit and is dropped).
    2. Split into C0 (left 28) and D0 (right 28).
    3. For each round, shift C and D left by SHIFTS[round], then apply PC-2
       to C+D to get the 48-bit subkey.

    Returns (subkeys, trace). trace holds C0/D0 and each round's Ci, Di, Ki
    for the Step View.
    """
    key_bits = bytes_to_bits(key)
    key56 = permute(key_bits, PC1)
    c, d = key56[:28], key56[28:]
    trace = {"key64": key_bits, "pc1": key56, "C0": c, "D0": d, "rounds": []}

    subkeys = []
    for round_no in range(16):
        c = left_shift(c, SHIFTS[round_no])
        d = left_shift(d, SHIFTS[round_no])
        k = permute(c + d, PC2)
        subkeys.append(k)
        trace["rounds"].append({"round": round_no + 1, "shift": SHIFTS[round_no],
                                "C": c, "D": d, "K": k})
    return subkeys, trace


# ---------------------------------------------------------------------------
# The round function f(R, K)
# ---------------------------------------------------------------------------

def sbox_lookup(box_number, six_bits):
    """
    Look up one S-box. box_number is 1..8, six_bits is a 6-char binary string.

    Row    = first bit + last bit   (2 bits -> 0..3)
    Column = middle 4 bits          (4 bits -> 0..15)
    Example: S1, input 011011 -> row '01' = 1, column '1101' = 13 -> S1[1][13] = 5
    """
    row = int(six_bits[0] + six_bits[5], 2)
    col = int(six_bits[1:5], 2)
    return S_BOXES[box_number - 1][row][col]


def feistel_f(right, subkey):
    """
    The DES round function f(R, K):
      1. Expansion E: 32 -> 48 bits
      2. XOR with the 48-bit subkey
      3. S-boxes: 8 groups of 6 bits -> 8 groups of 4 bits (48 -> 32)
      4. Permutation P
    Returns (output32, details) where details holds every intermediate value.
    """
    expanded = permute(right, E)
    xored = xor(expanded, subkey)

    sbox_inputs = [xored[i * 6:(i + 1) * 6] for i in range(8)]
    sbox_outputs = [format(sbox_lookup(i + 1, sbox_inputs[i]), "04b") for i in range(8)]
    substituted = "".join(sbox_outputs)

    output = permute(substituted, P)
    details = {"E": expanded, "xor": xored, "sbox_in": sbox_inputs,
               "sbox_out": sbox_outputs, "sbox": substituted, "P": output}
    return output, details


# ---------------------------------------------------------------------------
# One 64-bit block
# ---------------------------------------------------------------------------

def des_block(block_bits, subkeys):
    """
    Run one 64-bit block through DES with the given subkey order.
    (Normal order = encrypt, reversed order = decrypt.)

    Returns (output_bits, trace). trace has the IP output and, for each
    round, L, R and the f-function details.
    """
    permuted = permute(block_bits, IP)
    left, right = permuted[:32], permuted[32:]
    trace = {"input": block_bits, "ip": permuted, "L0": left, "R0": right, "rounds": []}

    for i in range(16):
        f_out, details = feistel_f(right, subkeys[i])
        new_right = xor(left, f_out)       # Ri = Li-1 XOR f(Ri-1, Ki)
        left = right                       # Li = Ri-1
        right = new_right
        trace["rounds"].append({"round": i + 1, "L": left, "R": right, "f": details})

    # After round 16 the halves are swapped: output is R16 L16
    preoutput = right + left
    output = permute(preoutput, FP)
    trace["preoutput"] = preoutput
    trace["output"] = output
    return output, trace


def encrypt_block(block_bits, subkeys):
    return des_block(block_bits, subkeys)


def decrypt_block(block_bits, subkeys):
    """Decryption = same algorithm with subkeys applied in reverse (K16 first)."""
    return des_block(block_bits, list(reversed(subkeys)))


# ---------------------------------------------------------------------------
# Padding (PKCS#7)
# ---------------------------------------------------------------------------

def pkcs7_pad(data, block_size=8):
    """
    Add N bytes, each with value N, so the length is a multiple of 8.
    If it's already a multiple of 8, add a full block of 8 x 0x08.
    'HELLO' (5 bytes) -> 'HELLO' + 03 03 03
    """
    n = block_size - (len(data) % block_size)
    return data + bytes([n] * n)


def pkcs7_unpad(data, block_size=8):
    """Remove PKCS#7 padding. Raises ValueError if padding is invalid
    (e.g. wrong key or tampered ciphertext)."""
    if not data or len(data) % block_size != 0:
        raise ValueError("Invalid padded data length")
    n = data[-1]
    if n < 1 or n > block_size or data[-n:] != bytes([n] * n):
        raise ValueError("Invalid PKCS#7 padding")
    return data[:-n]


# ---------------------------------------------------------------------------
# Whole messages: ECB and CBC modes
# ---------------------------------------------------------------------------

def split_blocks(data, block_size=8):
    return [data[i:i + block_size] for i in range(0, len(data), block_size)]


def des_encrypt(plaintext, key, mode="ECB", iv=None):
    """
    Encrypt bytes with DES.

    ECB (Electronic Codebook): each block is encrypted on its own.
        Ci = DES(Pi)
    CBC (Cipher Block Chaining): each block is XORed with the previous
        ciphertext block first (the IV for the first block).
        Ci = DES(Pi XOR Ci-1),  C0 = IV

    Returns (ciphertext_bytes, info) where info has the subkeys, padded
    data and a trace for every block.
    """
    subkeys, key_trace = generate_subkeys(key)
    padded = pkcs7_pad(plaintext)
    blocks = split_blocks(padded)

    if mode == "CBC":
        if iv is None:
            raise ValueError("CBC mode needs an IV")
        previous = bytes_to_bits(iv)

    cipher_bits = ""
    traces = []
    for block in blocks:
        bits = bytes_to_bits(block)
        if mode == "CBC":
            bits = xor(bits, previous)          # chain with previous block
        out, trace = encrypt_block(bits, subkeys)
        trace["plain_block"] = block
        traces.append(trace)
        cipher_bits += out
        if mode == "CBC":
            previous = out

    info = {"subkeys": subkeys, "key_trace": key_trace, "padded": padded,
            "blocks": blocks, "traces": traces, "mode": mode, "iv": iv}
    return bits_to_bytes(cipher_bits), info


def des_decrypt(ciphertext, key, mode="ECB", iv=None):
    """
    Decrypt bytes with DES (subkeys in reverse order) and remove padding.

    ECB: Pi = DES^-1(Ci)
    CBC: Pi = DES^-1(Ci) XOR Ci-1,  C0 = IV

    Returns plaintext bytes. Raises ValueError if the padding is invalid,
    which usually means a wrong key or tampered ciphertext.
    """
    subkeys, _ = generate_subkeys(key)
    blocks = split_blocks(ciphertext)
    if mode == "CBC":
        if iv is None:
            raise ValueError("CBC mode needs an IV")
        previous = bytes_to_bits(iv)

    plain_bits = ""
    for block in blocks:
        bits = bytes_to_bits(block)
        out, _ = decrypt_block(bits, subkeys)
        if mode == "CBC":
            out = xor(out, previous)
            previous = bits
        plain_bits += out

    return pkcs7_unpad(bits_to_bytes(plain_bits))


def des_decrypt_raw(ciphertext, key, mode="ECB", iv=None):
    """Like des_decrypt but never raises: returns (bytes, padding_ok).
    Useful in Stage 5 where the ciphertext may have been tampered with."""
    subkeys, _ = generate_subkeys(key)
    blocks = split_blocks(ciphertext)
    previous = bytes_to_bits(iv) if mode == "CBC" else None
    plain_bits = ""
    for block in blocks:
        bits = bytes_to_bits(block)
        out, _ = decrypt_block(bits, subkeys)
        if mode == "CBC":
            out = xor(out, previous)
            previous = bits
        plain_bits += out
    raw = bits_to_bytes(plain_bits)
    try:
        return pkcs7_unpad(raw), True
    except ValueError:
        return raw, False
