"""
config.py - game name, story text and difficulty settings.
Change GAME_NAME / AGENCY here to rename the whole game.
"""

GAME_NAME = "OPERATION NIGHTFALL"
AGENCY = "Shadow Cipher Bureau"

# Settings for each difficulty level.
#   prime_range     : range for random primes p and q (n must be > 255 so a byte fits)
#   mode            : DES mode of operation (ECB or CBC with IV)
#   max_msg_len     : max message length (Easy = one 64-bit block -> 7 chars + padding)
#   time_limit      : seconds allowed per challenge (Time Attack)
#   multiplier      : score multiplier
DIFFICULTY = {
    "EASY": {
        "prime_range": (17, 97),
        "mode": "ECB",
        "max_msg_len": 7,
        "time_limit": 90,
        "multiplier": 1,
    },
    "MEDIUM": {
        "prime_range": (101, 499),
        "mode": "ECB",
        "max_msg_len": 64,
        "time_limit": 60,
        "multiplier": 2,
    },
    "HARD": {
        "prime_range": (503, 2999),
        "mode": "CBC",
        "max_msg_len": 64,
        "time_limit": 45,
        "multiplier": 3,
    },
}

# Base points for each challenge (multiplied by the difficulty multiplier)
POINTS = {
    "prime_pick": 10,      # Stage 1: choosing real primes
    "e_pick": 10,          # Stage 1: choosing a valid e
    "sbox": 20,            # Stage 2: S-box mini-challenge
    "feistel": 10,         # Stage 2: bonus Feistel-structure question
    "key_recover": 20,     # Stage 3: recovering the DES key with d
    "avalanche": 10,       # Stage 4: Avalanche Effect challenge
    "verification": 20,    # Stage 5: verifying authenticity of a message
    "wrong": -5,           # penalty for a wrong answer
    "hint": -2,            # cost of using a hint
}
