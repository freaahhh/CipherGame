"""
main.py - launcher for Stages 1-3.

Run:   py main.py

Stages 4 (MD5) and 5 (verification) will be added by the teammate:
import their modules and call stage4.run(state) and stage5.run(state) below.
"""

import ui
import stage1_rsa
import stage2_des
import stage3_exchange
import stage4_md5
import stage5_verify
from config import GAME_NAME, AGENCY, DIFFICULTY
from game_state import GameState
from ui import color


def welcome():
    ui.banner(f"WELCOME TO {GAME_NAME}", f"{AGENCY} - Secure Messaging Training")
    ui.story("Agent, enemy listeners are everywhere. Your mission: send a secret")
    ui.story("report to HQ so that nobody can read it, steal the key, or change it.")
    print()
    name = input("  Enter your agent name: ").strip() or "Agent X"

    print()
    ui.info("Choose your difficulty level:")
    ui.info("  [1] EASY   - small primes, one-block message (ECB)")
    ui.info("  [2] MEDIUM - larger primes, multi-block message (ECB)")
    ui.info("  [3] HARD   - larger primes, CBC mode with IV")
    levels = {"1": "EASY", "2": "MEDIUM", "3": "HARD",
              "easy": "EASY", "medium": "MEDIUM", "hard": "HARD"}
    while True:
        c = input("  Difficulty [1/2/3]: ").strip().lower()
        if c in levels:
            level = levels[c]
            break
    s = DIFFICULTY[level]
    ui.info(f"{level}: {s['time_limit']}s per challenge, score x{s['multiplier']}.")
    ui.info(color("Tip: during a challenge type 'h' for a hint or 'v' for the Step View.", ui.DIM))
    return GameState(agent_name=name, difficulty=level)


def summary(state):
    ui.banner("MISSION REPORT (Stages 1-5)")
    for reason, pts in state.score_log:
        sign = "+" if pts > 0 else ""
        ui.info(f"{reason:<45} {sign}{pts}")
    print()
    for stage, secs in state.stage_times.items():
        ui.info(f"{stage}: {secs:.1f}s")
    ui.info(color(f"Agent {state.agent_name} | {state.difficulty} | "
                  f"Score: {state.score} | Time: {state.total_time():.1f}s", ui.BOLD))


def main():
    state = welcome()
    stage1_rsa.run(state)
    stage2_des.run(state)
    stage3_exchange.run(state)
    stage4_md5.run(state)     
    stage5_verify.run(state)   
    summary(state)


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\n  Mission aborted.")
