
"""
stage5_verify.py - Stage 5 / Challenge 5:
Decryption and Integrity Verification.
"""

import random
import time

import rsa_core as rsa
import des_core as des
import ui

from stage4_md5 import md5_hash


def _tamper_packet(packet, original_message, des_key):
    """Secretly tamper with the ciphertext or message."""

    tamper_type = "message"
    print("DEBUG tamper_type:", tamper_type)

    if tamper_type == "ciphertext":
        # Change one bit in the ciphertext.
        tampered_ciphertext = bytearray(packet["ciphertext"])
        tampered_ciphertext[0] ^= 1
        packet["ciphertext"] = bytes(tampered_ciphertext)

    else:
        # Change one byte in the original message.
        tampered_message = bytearray(original_message)
        tampered_message[0] ^= 1
        tampered_message = bytes(tampered_message)

        # Encrypt the changed message using the original DES key.
        packet["ciphertext"], _ = des.des_encrypt(
            tampered_message,
            des_key,
            packet["mode"],
            packet["iv"]
        )

    # Keep the original MD5 digest unchanged.


def _prepare_packet(state):
    """Prepare an authentic or tampered packet."""

    packet = state.packet().copy()
    packet["encrypted_key"] = state.encrypted_key.copy()

    is_tampered = random.choice([True, False])

    if is_tampered:
        _tamper_packet(packet, state.plaintext, state.des_key)

    return packet, is_tampered


def _decrypt_des_key(packet, state):
    """Decrypt the DES key using the RSA private key."""

    private_key = state.rsa["d"]
    modulus = state.rsa["n"]

    des_key = rsa.rsa_decrypt_bytes(
        packet["encrypted_key"],
        private_key,
        modulus
    )

    if len(des_key) != 8:
        raise ValueError("Invalid DES key length.")

    return des_key


def _decrypt_message(packet, des_key):
    """Decrypt the ciphertext using DES."""

    ciphertext = packet["ciphertext"]
    mode = packet["mode"]
    iv = packet["iv"]

    if not ciphertext or len(ciphertext) % 8 != 0:
        return None, False

    if len(des_key) != 8:
        return None, False

    if mode not in ("ECB", "CBC"):
        return None, False

    if mode == "CBC" and (iv is None or len(iv) != 8):
        return None, False

    try:
        plaintext, padding_ok = des.des_decrypt_raw(
            ciphertext,
            des_key,
            mode,
            iv
        )

        return plaintext, padding_ok

    except (ValueError, IndexError, TypeError):
        return None, False


def _verify_digest(decrypted_message, received_digest, padding_ok):
    """Compare the computed MD5 digest with the received digest."""

    if not padding_ok or decrypted_message is None:
        return "N/A", False

    computed_digest, _ = md5_hash(decrypted_message)

    is_authentic = computed_digest == received_digest

    return computed_digest, is_authentic


def run(state):
    """Run Stage 5: Decryption and Integrity Verification."""

    t0 = time.time()

    ui.banner("STAGE 5 - DECRYPTION AND INTEGRITY VERIFICATION")
    ui.show_time_limit(state)

    timer = ui.Timer(state.settings["time_limit"])

    # Prepare the packet for the receiver.
    packet, _ = _prepare_packet(state)

    ui.section("RECEIVED ENCRYPTED PACKET")
    ui.info(f"Encryption Mode: {packet['mode']}")
    ui.info(f"Encrypted DES Key: {packet['encrypted_key']}")
    ui.info(f"Ciphertext: {packet['ciphertext'].hex()}")
    ui.info(f"Received Digest: {packet['md5_digest']}")

    # Recover the DES key using RSA.
    try:
        des_key = _decrypt_des_key(packet, state)
    except (ValueError, KeyError, TypeError):
        des_key = None

    # Decrypt the message using DES.
    if des_key is not None:
        decrypted_message, padding_ok = _decrypt_message(
            packet, des_key
        )
    else:
        decrypted_message, padding_ok = None, False

    # Verify the message using MD5.
    computed_digest, is_authentic = _verify_digest(
        decrypted_message,
        packet["md5_digest"],
        padding_ok
    )

    # Display the verification results.
    ui.section("INTEGRITY VERIFICATION")

    if decrypted_message is not None and padding_ok:
        ui.info(
            "Decrypted Message: "
            + decrypted_message.decode("utf-8", errors="replace")
        )
    else:
        ui.info("Decrypted Message: Unable to decrypt")

    ui.info(f"Received Digest:  {packet['md5_digest']}")
    ui.info(f"Computed Digest: {computed_digest}")

    # Ask the player to identify the packet status.
    hint = (
        "Compare both MD5 digests. "
        "Matching digests indicate an authentic message."
    )

    answer = ui.ask(
        "Is this message AUTHENTIC [1] or TAMPERED [2]?",
        state,
        hint=hint
    ).strip()

    while answer not in ("1", "2"):
        ui.fail("Please enter 1 or 2.")

        answer = ui.ask(
            "Your answer: ",
            state,
            hint=hint
        ).strip()

    correct_answer = "1" if is_authentic else "2"
    correct = answer == correct_answer

    # Award or deduct points.
    ui.award(
        state,
        correct,
        "verification",
        timer,
        "Stage 5 Integrity Verification"
    )

    state.stage_times["Stage 5"] = time.time() - t0

    # Complete the mission.
    ui.banner("MISSION COMPLETE!")
    ui.info(f"Score: {state.score}")
    ui.info(f"Time: {state.stage_times['Stage 5']:.2f} seconds")

    ui.pause()
