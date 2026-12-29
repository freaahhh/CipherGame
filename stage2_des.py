"""
stage2_des.py - Stage 2 / Challenge 2: DES Key Generation and Encryption.

Flow:
  1. Random 64-bit DES key (or an 8-character key typed by the player), shown in hex.
  2. Generate the 16 subkeys (PC-1, left shifts, PC-2). The player may view them.
  3. Player enters a message -> binary -> PKCS#7 padding -> 64-bit blocks.
  4. Encrypt each block (IP, 16 Feistel rounds, FP). ECB, or CBC with an IV on Hard.
  5. Show round outputs L|R and the ciphertext in hex.
  6. Mini-challenge: S-box lookup question (+ bonus Feistel question).
Results are stored in state.des_key, state.subkeys, state.plaintext,
state.ciphertext, state.mode, state.iv, state.des_info.
"""

import os
import random
import time

import des_core as des
import ui
from ui import color, group


# ---------------------------------------------------------------------------
# Step View screens
# ---------------------------------------------------------------------------

def show_subkeys(key_trace):
    ui.section("STEP VIEW: Key schedule")
    ui.info(f"64-bit key : {group(key_trace['key64'], 8)}")
    ui.info(f"After PC-1 : {group(key_trace['pc1'], 7)}   (56 bits, parity bits dropped)")
    ui.info(f"C0 = {key_trace['C0']}   D0 = {key_trace['D0']}")
    print()
    ui.info(f"{'Rnd':>3} {'Shift':>5}  {'C (28 bits)':<28}  {'D (28 bits)':<28}  K (48 bits, hex)")
    for r in key_trace["rounds"]:
        ui.info(f"{r['round']:>3} {r['shift']:>5}  {r['C']}  {r['D']}  {des.bits_to_hex(r['K'])}")


def show_rounds(trace):
    """Show L|R after every round for one block (as in the sample game flow)."""
    ui.info(f"After IP   : L0 = {des.bits_to_hex(trace['L0'])}  R0 = {des.bits_to_hex(trace['R0'])}")
    for r in trace["rounds"]:
        ui.info(f"Round {r['round']:>2} output: [L{r['round']} | R{r['round']}] = "
                f"[{des.bits_to_hex(r['L'])} | {des.bits_to_hex(r['R'])}]")
    ui.info(f"Swap R16|L16 then FP -> {des.bits_to_hex(trace['output'])}")


def show_round_detail(trace, round_no):
    """Everything that happens inside f(R, K) for one round."""
    r = trace["rounds"][round_no - 1]
    prev_r = trace["R0"] if round_no == 1 else trace["rounds"][round_no - 2]["R"]
    f = r["f"]
    ui.section(f"STEP VIEW: inside round {round_no}")
    ui.info(f"{'R' + str(round_no - 1):<13}: {group(prev_r)}")
    ui.info(f"E(R) 48 bits : {group(f['E'], 6)}")
    ui.info(f"{'XOR K' + str(round_no):<13}: {group(f['xor'], 6)}")
    ui.info("S-boxes      : " + "  ".join(
        f"S{i + 1}:{f['sbox_in'][i]}->{f['sbox_out'][i]}" for i in range(4)))
    ui.info("               " + "  ".join(
        f"S{i + 1}:{f['sbox_in'][i]}->{f['sbox_out'][i]}" for i in range(4, 8)))
    ui.info(f"P(S-box out) : {group(f['P'])}   = f(R, K)")
    ui.info(f"L{round_no} = R{round_no - 1}          = {des.bits_to_hex(r['L'])}")
    ui.info(f"R{round_no} = L{round_no - 1} XOR f(R,K) = {des.bits_to_hex(r['R'])}")


def show_sbox_table(box):
    ui.info(f"S{box} table (rows 0-3, columns 0-15):")
    ui.info("      " + " ".join(f"{c:>2}" for c in range(16)))
    for row in range(4):
        ui.info(f"  r{row}: " + " ".join(f"{v:>2}" for v in des.S_BOXES[box - 1][row]))


# ---------------------------------------------------------------------------
# Steps of the stage
# ---------------------------------------------------------------------------

def _choose_key():
    ui.story("HQ needs a fresh 64-bit DES session key for this message.")
    ui.info("Choose between Random key [R] or Enter an 8-character key [K]")
    while True:
        c = input("  Your choice [R|K]  : ").strip().lower()
        if c in ("r", ""):
            return des.generate_key()
        if c == "k":
            text = input("  Enter exactly 8 characters: ")
            data = text.encode("utf-8")
            if len(data) == 8:
                return data
            ui.info(f"That is {len(data)} bytes; it must be exactly 8.")


def _get_message(state):
    limit = state.settings["max_msg_len"]
    while True:
        text = input(f"  Enter a message to encrypt (1-{limit} characters): ")
        data = text.encode("utf-8")
        if 1 <= len(data) <= limit:
            return data
        if state.difficulty == "EASY" and len(data) > limit:
            ui.info("Easy mode uses ONE 64-bit block: 7 characters max (1 byte is padding).")
        else:
            ui.info(f"Message must be 1-{limit} characters.")


def _sbox_challenge(state, info):
    """Mini-challenge: compute one S-box output from a real round of the encryption."""
    trace = info["traces"][0]
    round_no = random.randint(1, 16)
    box = random.randint(1, 8)
    six = trace["rounds"][round_no - 1]["f"]["sbox_in"][box - 1]
    answer = des.sbox_lookup(box, six)

    ui.section("MINI-CHALLENGE: Crack the S-box")
    ui.story(f"In round {round_no} of block 1, S-box S{box} received the 6-bit input {six}.")
    ui.story("What is the S-box output? (decimal 0-15 or 4-bit binary)")
    print()
    show_sbox_table(box)
    print()
    ui.show_time_limit(state)

    hint = ("Row = first bit + last bit (2 bits). Column = the middle 4 bits. "
            f"For {six}: row = '{six[0]}{six[5]}', column = '{six[1:5]}'.")
    view = lambda: show_round_detail(trace, round_no)

    timer = ui.Timer(state.settings["time_limit"])
    reply = ui.ask(f"S{box}({six}) = ?", state, hint, view).replace(" ", "")
    try:
        value = int(reply, 2) if len(reply) == 4 and set(reply) <= {"0", "1"} else int(reply)
    except ValueError:
        value = None
    ui.award(state, value == answer, "sbox", timer, "Stage 2: S-box challenge")
    row, col = int(six[0] + six[5], 2), int(six[1:5], 2)
    ui.info(f"Answer: row {row}, column {col} -> S{box}[{row}][{col}] = {answer} = {answer:04b}")


def _feistel_challenge(state):
    """Bonus question on the Feistel structure."""
    k = random.randint(2, 16)
    ui.section("BONUS: Feistel structure")
    ui.story(f"In DES round {k}, what is the new left half L{k}?")
    options = [
        (f"R{k - 1}", True),
        (f"L{k - 1} XOR f(R{k - 1}, K{k})", False),
        (f"K{k}", False),
        (f"L{k - 1}", False),
    ]
    random.shuffle(options)
    for i, (text, _) in enumerate(options):
        ui.info(f"  [{chr(65 + i)}] {text}")
    hint = "In a Feistel round, the old right half simply moves to the left."
    timer = ui.Timer(state.settings["time_limit"])
    reply = ui.ask("Your answer (A-D)", state, hint).upper()
    idx = ord(reply[0]) - 65 if reply else -1
    correct = 0 <= idx < 4 and options[idx][1]
    ui.award(state, correct, "feistel", timer, "Stage 2: Feistel bonus")
    ui.info(f"L{k} = R{k - 1}, and R{k} = L{k - 1} XOR f(R{k - 1}, K{k}).")


def run(state):
    """Play Stage 2. Fills the DES fields of state."""
    t0 = time.time()
    ui.banner("STAGE 2: LOCK THE MESSAGE (DES Encryption)",
              "Mission: encrypt your secret report with a DES session key.")

    # 1. Key
    key = _choose_key()
    ui.info(color(f"Your DES key: {key.hex().upper()}", ui.BOLD) + f"   (binary {group(des.bytes_to_bits(key), 8)})")

    # 2. Subkeys
    subkeys, key_trace = des.generate_subkeys(key)
    ui.info("16 round subkeys generated with PC-1, left circular shifts and PC-2.")
    if ui.ask_yes_no("View 16 subkeys?"):
        show_subkeys(key_trace)

    # 3. Message
    print()
    plaintext = _get_message(state)
    mode = state.settings["mode"]
    iv = os.urandom(8) if mode == "CBC" else None

    ui.section("Preparing the message")
    ui.info(f"Text   : {plaintext.decode('utf-8')}")
    ui.info(f"Hex    : {plaintext.hex().upper()}")
    ui.info(f"Binary : {group(des.bytes_to_bits(plaintext), 8)}")
    padded = des.pkcs7_pad(plaintext)
    pad_n = padded[-1]
    ui.info(f"PKCS#7 : added {pad_n} byte(s) of value {pad_n:02X} -> {padded.hex().upper()}")
    blocks = des.split_blocks(padded)
    ui.info(f"Blocks : {len(blocks)} x 64-bit -> " + " | ".join(b.hex().upper() for b in blocks))
    ui.info(f"Mode   : {mode}" + (f"   IV = {iv.hex().upper()}" if iv else ""))
    if mode == "CBC":
        ui.info("CBC: each plaintext block is XORed with the previous ciphertext block (IV first).")

    # 4. Encrypt
    ciphertext, info = des.des_encrypt(plaintext, key, mode, iv)

    ui.section("Encrypting block 1 (IP -> 16 Feistel rounds -> FP)")
    show_rounds(info["traces"][0])

    while True:
        choice = input("  Inspect a round in detail? Enter 1-16, "
                       + (f"b=other block, " if len(blocks) > 1 else "")
                       + "or Enter to continue: ").strip().lower()
        if choice == "":
            break
        if choice == "b" and len(blocks) > 1:
            n = input(f"  Which block (1-{len(blocks)})? ").strip()
            if n.isdigit() and 1 <= int(n) <= len(blocks):
                ui.section(f"Block {n}")
                show_rounds(info["traces"][int(n) - 1])
            continue
        if choice.isdigit() and 1 <= int(choice) <= 16:
            show_round_detail(info["traces"][0], int(choice))

    print()
    ui.info(color(f"Your ciphertext: {ciphertext.hex().upper()}", ui.BOLD + ui.GREEN))

    # 5. Mini-challenges
    _sbox_challenge(state, info)
    _feistel_challenge(state)

    state.des_key = key
    state.subkeys = subkeys
    state.plaintext = plaintext
    state.ciphertext = ciphertext
    state.mode = mode
    state.iv = iv
    state.des_info = info
    state.stage_times["Stage 2"] = time.time() - t0
    ui.pause()
    return ciphertext
