import math

# Step 1: Apply MD5 padding to the message
def md5_padding(message):
    original_length = len(message) * 8
    message += b"\x80"

    while len(message) % 64 != 56:
        message += b"\x00"

    message += original_length.to_bytes(8, "little")
    return message

# Step 1: Show the MD5 padding process
def md5_padding_details(message):
    original_length = len(message) * 8
    after_marker = message + b"\x80"
    zero_count = (56 - len(after_marker) % 64) % 64 # Add zero bytes until the length is 56 modulo 64

    after_zeros = after_marker + (b"\x00" * zero_count)
    length_bytes = original_length.to_bytes(8, "little") # Convert the original bit length into 8 little-endian bytes

    padded_message = after_zeros + length_bytes # Append the original length to complete the padding

    return after_marker, zero_count, after_zeros, length_bytes, padded_message

# Step 2: Generate the 64 MD5 Constants
def md5_constants():
    T = []
    for i in range(1, 65):
        value = int((2 ** 32) * abs(math.sin(i)))
        T.append(value)
    return T

# Step 3: MD5 Auxiliary Functions (F, G, H, I)
def F(b, c, d):
    return ((b & c) | (~b & d)) & 0xFFFFFFFF # ((b AND c) OR (NOT b AND d)) AND 0xFFFFFFFF to ensure 32-bit result

def G(b, c, d):
    return ((d & b) | (~d & c)) & 0xFFFFFFFF # ((d AND b) OR (NOT d AND c)) AND 0xFFFFFFFF to ensure 32-bit result

def H(b, c, d):
    return (b ^ c ^ d) & 0xFFFFFFFF # (b XOR c XOR d) AND 0xFFFFFFFF to ensure 32-bit result

def I(b, c, d):
    return (c ^ (b | ~d)) & 0xFFFFFFFF # (c XOR (b OR NOT d)) AND 0xFFFFFFFF to ensure 32-bit result

# Step 4: Left Rotation
def left_rotate(value, shift):
    return ((value << shift) | (value >> (32 - shift))) & 0xFFFFFFFF  # Rotate the bits to the left and keep the result within 32 bits

# Step 5: Split a 512-bit block into 16 words
def md5_words(block):
    words = []

    for i in range(0, 64, 4): # Read every 4 bytes as one 32-bit little-endian word
        word = int.from_bytes(block[i:i+4], "little")
        words.append(word)

    return words

# Step 6: Select the MD5 round function and message word
def md5_round_function(i, b, c, d):
    if 0 <= i <= 15:
        f = F(b, c, d)
        g = i

    elif 16 <= i <= 31:
        f = G(b, c, d)
        g = (5 * i + 1) % 16

    elif 32 <= i <= 47:
        f = H(b, c, d)
        g = (3 * i + 5) % 16

    else:
        f = I(b, c, d)
        g = (7 * i) % 16

    return f, g

# Step 7: MD5 Shift Amounts
# Each round uses four rotation amounts repeatedly
MD5_SHIFTS = [
    7, 12, 17, 22,
    5, 9, 14, 20,
    4, 11, 16, 23,
    6, 10, 15, 21
]

def md5_shift_amount(i):
    return MD5_SHIFTS[(i // 16) * 4 + (i % 4)]   # Select the shift amount based on the current operation

# Step 8: Perform one MD5 operation
def md5_operation(i, a, b, c, d, words, T):
    f, g = md5_round_function(i, b, c, d)
    s = md5_shift_amount(i)

    temp = (a + f + T[i] + words[g]) & 0xFFFFFFFF   # Add the current values, constant and selected message word
    new_b = (b + left_rotate(temp, s)) & 0xFFFFFFFF   # Rotate the temporary value and add it to B

    return d, new_b, b, c

# Step 9: Generate the MD5 Digest
def md5_hash(message):
    padded_message = md5_padding(message)
    T = md5_constants()

    # Initialize the four MD5 hash values
    A = 0x67452301
    B = 0xEFCDAB89
    C = 0x98BADCFE
    D = 0x10325476

    all_round_results = {} # Store round results for every message block

    # Process the padded message in 512-bit blocks
    for block_number, block_start in enumerate(
        range(0, len(padded_message), 64), start=1
    ):
        block = padded_message[block_start:block_start + 64]
        words = md5_words(block)

        a, b, c, d = A, B, C, D

        round_results = {}

        # Perform 64 operations for each message block
        for i in range(64):
            a, b, c, d = md5_operation(
                i, a, b, c, d, words, T
            )

            # Save the working values at the end of each round
            if i in [15, 31, 47, 63]:
                round_results[i // 16 + 1] = {
                    "A": hex(a),
                    "B": hex(b),
                    "C": hex(c),
                    "D": hex(d)
                }

        all_round_results[block_number] = round_results # Store the four rounds for the current block

        # Add the working values back to the initial hash values
        A = (A + a) & 0xFFFFFFFF
        B = (B + b) & 0xFFFFFFFF
        C = (C + c) & 0xFFFFFFFF
        D = (D + d) & 0xFFFFFFFF

    # Convert the final hash values into a 128-bit digest
    digest = (
        A.to_bytes(4, "little") +
        B.to_bytes(4, "little") +
        C.to_bytes(4, "little") +
        D.to_bytes(4, "little")
    )
    return digest.hex(), all_round_results


# Step 10: Count the number of changed bits between two MD5 digests
def count_changed_bits(original_digest, modified_digest):
    original = bytes.fromhex(original_digest)
    modified = bytes.fromhex(modified_digest)
    changed_bits = 0

    for a, b in zip(original, modified):  # Compare each byte and count the different bits
        changed_bits += bin(a ^ b).count("1")

    return changed_bits

# Step 11: Run Stage 4 - MD5 Message Integrity
def run(state):
    from ui import (
        banner, section, info, success, fail,
        story, pause, ask, show_time_limit,
        Timer, penalty, award
    )

    banner(
        "STAGE 4 - MD5 MESSAGE INTEGRITY",
        "Generate a digital fingerprint for the original message"
    )

    story(
        "Agent, we need to create a digital fingerprint "
        "before sending the packet."
    )

    original_message = state.plaintext # Get the original plaintext from Stage 2

    section("ORIGINAL MESSAGE")
    info(f"Message: {original_message.decode('utf-8', errors='replace')}")
    while True:
        view_padding = ask("View MD5 padding process? [Y/N]").strip().lower()

        if view_padding in ("y", "n"):
            break

        fail("Please enter Y or N.")

    if view_padding == "y":
        after_marker, zero_count, after_zeros, length_bytes, padded_message = md5_padding_details(original_message)

        section("MD5 PADDING PROCESS")
        info(f"Original Length: {len(original_message)} bytes ({len(original_message) * 8} bits)")
        info(f"After adding 0x80: {after_marker.hex(' ')}")
        info(f"Zero Padding: {zero_count} zero bytes")
        info(f"Length Field: {length_bytes.hex(' ')}")
        info(f"Final Padded Length: {len(padded_message)} bytes")
        info("Final Padded Message (hex):")
        for i in range(0, len(padded_message), 16):
            info(f"{i:04}: {padded_message[i:i+16].hex(' ')}")

    original_digest, round_results = md5_hash(original_message)

    state.md5_digest = original_digest # Store the original MD5 digest for Stage 5 verification

    # Display the original MD5 digest
    section("MD5 DIGEST")
    info(f"MD5 Digest: {original_digest}")
    success("Original MD5 digest generated successfully.")

    while True:
        view_rounds = ask("View MD5 round results? [Y/N]").strip().lower()

        if view_rounds in ("y", "n"):
            break

        fail("Please enter Y or N.")

    # Display the four MD5 round results if the player chooses Y
    if view_rounds == "y":
        section("MD5 ROUND RESULTS")

        for block_number, rounds in round_results.items():
            info(f"BLOCK {block_number}")

            for round_number, values in rounds.items():
                info(f"Round {round_number}")
                info(f"  A: {values['A']}")
                info(f"  B: {values['B']}")
                info(f"  C: {values['C']}")
                info(f"  D: {values['D']}")

    # Avalanche Effect Challenge
    section("AVALANCHE EFFECT CHALLENGE")
    story("Change only ONE character in the original message.")
    info("Observe how a small change affects the MD5 digest.")

    show_time_limit(state)
    timer = Timer(state.settings["time_limit"])
    original_text = original_message.decode("utf-8", errors="replace")
    first_try = True

    hint = "Change exactly ONE character. Keep the message length unchanged."

    while True:
        modified_text = ask(
            "Enter your modified message",
            state=state,
            hint=hint
        )

        # Check whether the message has the same length
        if len(modified_text) != len(original_text):
            fail("The modified message must have the same length.")
            penalty(state, "Invalid message length")
            first_try = False
            continue

        # Count how many characters are different
        differences = sum(
            a != b for a, b in zip(original_text, modified_text)
        )

        # Check whether exactly one character was changed
        if differences != 1:
            fail("Please change exactly ONE character.")
            penalty(state, "Incorrect character changes")
            first_try = False
            continue

        modified_digest, _ = md5_hash(modified_text.encode("utf-8"))

        # Count the number of changed bits
        changed_bits = count_changed_bits(
            original_digest, modified_digest
        )

        # Display the avalanche effect results
        info(f"Original Message: {original_text}")
        info(f"Original MD5: {original_digest}")
        info(f"Modified Message: {modified_text}")
        info(f"Modified MD5: {modified_digest}")
        info(f"Changed Bits: {changed_bits} / 128")

        break
  
    award(
        state,
        True,
        "avalanche",
        timer,
        "Stage 4: Avalanche Effect",
        retried=not first_try
    )
    pause()