"""
ui.py - small helpers for printing and asking questions in the terminal.
Shared by every stage so the game looks consistent.

During a challenge the player can type:
    h  -> show a hint (costs points)
    v  -> open the Step View (intermediate values, free)
"""

import os
import time

from config import POINTS

os.system("")  # turns on ANSI colours in the Windows terminal

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
CYAN = "\033[96m"


def color(text, c):
    return f"{c}{text}{RESET}"


def banner(title, subtitle=""):
    line = "=" * 64
    print()
    print(color(line, CYAN))
    print(color(f"  {title}", BOLD + CYAN))
    if subtitle:
        print(color(f"  {subtitle}", DIM))
    print(color(line, CYAN))


def section(title):
    print()
    print(color(f"--- {title} ---", YELLOW))


def info(text):
    print(f"  {text}")


def success(text):
    print(color(f"  [OK] {text}", GREEN))


def fail(text):
    print(color(f"  [X] {text}", RED))


def story(text):
    print(color(f"  >> {text}", BLUE))


def pause(msg="Press Enter to continue..."):
    input(color(f"\n  {msg}", DIM))


def ask(prompt, state=None, hint=None, step_view=None):
    """
    Ask a question. Handles 'h' (hint) and 'v' (step view) without leaving
    the question. Returns the player's answer (stripped string).
    """
    extras = []
    if hint:
        extras.append("h=hint")
    if step_view:
        extras.append("v=step view")
    suffix = color(f" ({', '.join(extras)})", DIM) if extras else ""
    hint_used = False

    while True:
        answer = input(f"  {prompt}{suffix}: ").strip()
        low = answer.lower()
        if low == "h" and hint:
            print(color(f"  HINT: {hint}", YELLOW))
            if state is not None and not hint_used:
                state.add_points(POINTS["hint"], "Hint used")
                print(color(f"  ({POINTS['hint']} points)", DIM))
            hint_used = True
            continue
        if low == "v" and step_view:
            step_view()
            continue
        return answer


def ask_yes_no(prompt):
    while True:
        a = input(f"  {prompt} [Y/N]: ").strip().lower()
        if a in ("y", "yes"):
            return True
        if a in ("n", "no"):
            return False


def ask_int(prompt, state=None, hint=None, step_view=None):
    """Ask until the player types a whole number."""
    while True:
        a = ask(prompt, state, hint, step_view)
        try:
            return int(a)
        except ValueError:
            print(color("  Please enter a whole number.", DIM))


class Timer:
    """
    Time Attack timer for one challenge.
        t = Timer(limit)        # starts counting
        ... ask question ...
        t.stop()  -> seconds taken;  t.expired -> True if over the limit
    """

    def __init__(self, limit):
        self.limit = limit
        self.start = time.time()
        self.elapsed = 0.0

    def stop(self):
        self.elapsed = time.time() - self.start
        return self.elapsed

    @property
    def expired(self):
        return self.elapsed > self.limit


def penalty(state, reason):
    """Lose points for one wrong attempt (used when the player may retry)."""
    pts = state.add_points(POINTS["wrong"], reason)
    print(color(f"  ({pts} points)", DIM))


def award(state, correct, points_key, timer, reason, retried=False):
    """
    Give or take points after a challenge.
    Correct and in time -> full points. Correct but too slow -> 0.
    Wrong -> penalty.
    retried=True means the player already paid a penalty for each wrong
    attempt and finished in the end: no bonus, but no extra penalty either.
    """
    timer.stop()
    t = f"{timer.elapsed:.1f}s / {timer.limit}s"
    if correct and not timer.expired:
        pts = state.add_points(POINTS[points_key], reason)
        success(f"Correct! +{pts} points  ({t})")
    elif correct:
        state.add_points(0, reason + " (too slow)")
        print(color(f"  [!] Correct, but time's up! 0 points  ({t})", YELLOW))
    elif retried:
        print(color(f"  [!] Done, but not on the first try: no bonus  ({t})", YELLOW))
    else:
        pts = state.add_points(POINTS["wrong"], reason + " (wrong)")
        fail(f"Wrong answer. {pts} points  ({t})")


def show_time_limit(state):
    info(color(f"TIME ATTACK: {state.settings['time_limit']} seconds for this challenge.", DIM))


def group(bits, size=4):
    """'01101001' -> '0110 1001' for readability."""
    return " ".join(bits[i:i + size] for i in range(0, len(bits), size))
