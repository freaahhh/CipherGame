"""
stage3_exchange.py - Stage 3 / Challenge 3: Secure Key Exchange using RSA.

The DES key must never travel in plain form. So:
  1. Encrypt each of the 8 DES key bytes with the receiver's RSA public key (n, e):
         c = m^e mod n          (n is small, so we go byte by byte: 0 <= m <= 255 < n)
  2. Show the encrypted key.
  3. The player plays the receiver: enters the private key d to decrypt
         m = c^d mod n
     and the game checks the recovered key matches the original.
Result is stored in state.encrypted_key.
"""

import time

import rsa_core as rsa
import ui
from ui import color

MAX_ATTEMPTS = 3


def _encrypt_view(key, enc, e, n):
    ui.section("STEP VIEW: RSA encryption of each key byte  (c = m^e mod n)")
    for i, (m, c) in enumerate(zip(key, enc), 1):
        ui.info(f"byte {i}: m = {m:>3} (0x{m:02X})  ->  c = {m}^{e} mod {n} = {c}")


def _decrypt_view(enc, d, n):
    ui.section("STEP VIEW: RSA decryption of each byte  (m = c^d mod n)")
    for i, c in enumerate(enc, 1):
        m = rsa.rsa_decrypt_int(c, d, n)
        ui.info(f"byte {i}: c = {c:>8}  ->  m = {c}^{d} mod {n} = {m}  (0x{m & 0xFF:02X})")


def _square_multiply_demo(m, e, n):
    """Show square-and-multiply for one value, so the method is visible."""
    ui.section(f"STEP VIEW: square-and-multiply for {m}^{e} mod {n}")
    ui.info(f"e = {e} in binary = {e:b}  (read bits from right to left)")
    result, base, exp, step = 1, m % n, e, 1
    while exp > 0:
        bit = exp & 1
        if bit:
            new = (result * base) % n
            ui.info(f"step {step}: bit=1 -> result = {result} x {base} mod {n} = {new}")
            result = new
        else:
            ui.info(f"step {step}: bit=0 -> result stays {result}")
        base = (base * base) % n
        exp >>= 1
        step += 1
    ui.info(f"Result: {m}^{e} mod {n} = {result}")


def run(state):
    """Play Stage 3. Needs state.rsa (Stage 1) and state.des_key (Stage 2)."""
    t0 = time.time()
    kp = state.rsa
    n, e, d = kp["n"], kp["e"], kp["d"]
    key = state.des_key

    ui.banner("STAGE 3: SMUGGLE THE KEY (RSA Key Exchange)",
              "Mission: deliver the DES key to the receiver without anyone reading it.")
    ui.story("Sending the DES key in plain form would let an eavesdropper read everything.")
    ui.story(f"So we lock it with the receiver's PUBLIC key (n, e) = ({n}, {e}).")
    ui.story(f"n = {n} is too small for the whole 64-bit key, so we encrypt it byte by byte.")

    # 1. Encrypt
    enc = rsa.rsa_encrypt_bytes(key, e, n)
    print()
    ui.info(f"DES key (hex)   : {key.hex().upper()}")
    ui.info(f"DES key (bytes) : {list(key)}")
    ui.info(color(f"DES key encrypted with RSA public key: {enc}", ui.BOLD + ui.GREEN))
    if ui.ask_yes_no("View the encryption of each byte?"):
        _encrypt_view(key, enc, e, n)
        _square_multiply_demo(key[0], e, n)

    # 2. Receiver recovers the key with d
    ui.section("CHALLENGE: You are now the receiver")
    ui.story("Intercepted packet arrived. Only the holder of the private key can open it.")
    ui.show_time_limit(state)
    hint = (f"d is the private exponent from Stage 1. It satisfies e*d mod phi(n) = 1 "
            f"with e = {e}, phi(n) = {kp['phi']}.")

    def step_view():
        # The decryption steps contain d, so confirm before revealing it.
        if ui.ask_yes_no("Step View reveals d. Show it anyway?"):
            _decrypt_view(enc, d, n)

    timer = ui.Timer(state.settings["time_limit"])
    recovered_ok = False
    attempts = 0
    while attempts < MAX_ATTEMPTS:
        attempts += 1
        guess = ui.ask_int(f"Enter your private key d (attempt {attempts}/{MAX_ATTEMPTS})",
                           state, hint, step_view)
        if guess <= 0:
            ui.info("d must be a positive number.")
            continue
        recovered = rsa.rsa_decrypt_bytes(enc, guess, n)
        ui.info(f"Recovered key : {recovered.hex().upper()}")
        ui.info(f"Original key  : {key.hex().upper()}")
        if recovered == key:
            ui.success("Keys MATCH. The DES key arrived safely!")
            recovered_ok = True
            break
        ui.fail("Keys do NOT match. That is not the right private key.")
        ui.penalty(state, "Stage 3: wrong private key")

    if recovered_ok:
        ui.award(state, attempts == 1, "key_recover", timer,
                 "Stage 3: recovered DES key", retried=True)
    else:
        timer.stop()
        state.add_points(-10, "Stage 3: failed to recover key")
        ui.fail(f"Out of attempts. The correct d was {d}. -10 points")
        _decrypt_view(enc, d, n)

    # 3. The packet so far
    ui.section("Packet ready for the receiver")
    ui.info(f"DES ciphertext      : {state.ciphertext.hex().upper()}")
    ui.info(f"RSA-encrypted key   : {enc}")
    if state.iv:
        ui.info(f"IV (CBC)            : {state.iv.hex().upper()}")
    ui.info("MD5 digest          : (added in Stage 4)")

    state.encrypted_key = enc
    state.stage_times["Stage 3"] = time.time() - t0
    ui.pause()
    return enc
