"""
game_state.py - one object that carries everything between stages.

Stages 1-3 fill in the RSA, DES and key-exchange fields.
Stages 4-5 (teammate) can read them, e.g.:
    state.plaintext, state.ciphertext, state.des_key, state.iv, state.mode,
    state.rsa (dict with n, e, d, ...), state.encrypted_key (list of ints)
"""

import time
from dataclasses import dataclass, field

from config import DIFFICULTY


@dataclass
class GameState:
    agent_name: str = "Agent"
    difficulty: str = "EASY"

    # Score and timing
    score: int = 0
    score_log: list = field(default_factory=list)      # (reason, points)
    stage_times: dict = field(default_factory=dict)    # stage name -> seconds
    start_time: float = field(default_factory=time.time)

    # Stage 1 - RSA
    rsa: dict = field(default_factory=dict)            # p, q, n, phi, e, d, euclid_steps

    # Stage 2 - DES
    des_key: bytes = b""
    subkeys: list = field(default_factory=list)        # 16 x 48-bit strings
    plaintext: bytes = b""
    ciphertext: bytes = b""
    mode: str = "ECB"
    iv: bytes = None
    des_info: dict = field(default_factory=dict)       # traces for Step View

    # Stage 3 - key exchange
    encrypted_key: list = field(default_factory=list)  # RSA ciphertext of each key byte

    # Stage 4 - MD5
    md5_digest: str = ""  # MD5 digest of the original plaintext

    @property
    def settings(self):
        return DIFFICULTY[self.difficulty]

    def add_points(self, points, reason):
        """Add (or subtract) points, scaled by difficulty for positive points."""
        if points > 0:
            points *= self.settings["multiplier"]
        self.score += points
        self.score_log.append((reason, points))
        return points

    def total_time(self):
        return time.time() - self.start_time

    def packet(self):
        """The packet sent to the receiver (Stage 4 adds the MD5 digest)."""
        return {
            "ciphertext": self.ciphertext,
            "encrypted_key": self.encrypted_key,
            "mode": self.mode,
            "iv": self.iv,
            "md5_digest": self.md5_digest,
        }
