"""
stage1_rsa.py - Stage 1 / Challenge 1: RSA Key Generation.

Flow:
  1. Show a list of random numbers (some prime, some not). The player selects p and q.
  2. Validate both with is_prime(). A wrong pick costs points and shows a factor.
  3. Compute n = p*q and phi(n) = (p-1)(q-1).
  4. Player chooses e from a list. Only e with gcd(e, phi) = 1 is valid.
  5. Compute d with the Extended Euclidean Algorithm and display both keys.
Result is stored in state.rsa.
"""

import random
import time

import rsa_core as rsa
import ui
from ui import color


def _prime_step_view(numbers):
    """Step View: show the trial-division test for each candidate number."""
    ui.section("STEP VIEW: Prime test (trial division)")
    ui.info("A number n is prime if nothing from 2 to sqrt(n) divides it.")
    for n in numbers:
        limit = int(n ** 0.5)
        ok, factor = rsa.is_prime(n)
        if ok:
            ui.info(f"{n:>5}: tried divisors 2..{limit}, none divide it -> PRIME")
        else:
            ui.info(f"{n:>5}: {n} = {factor} x {n // factor}  -> NOT prime")


def _gcd_trace(a, b):
    """Return the list of Euclid steps 'a = q*b + r' as text."""
    lines = []
    while b != 0:
        q, r = divmod(a, b)
        lines.append(f"{a} = {q} x {b} + {r}")
        a, b = b, r
    return lines, a


def _e_step_view(phi, options):
    ui.section("STEP VIEW: gcd(e, phi) with the Euclidean algorithm")
    for e, _ in options:
        lines, g = _gcd_trace(phi, e)
        verdict = color("valid", ui.GREEN) if g == 1 else color("INVALID", ui.RED)
        ui.info(f"e = {e}:  " + "  ->  ".join(lines) + f"   gcd = {g}  {verdict}")


def _euclid_table(kp):
    """Step View: the Extended Euclidean table used to find d."""
    ui.section("STEP VIEW: Extended Euclidean Algorithm (finding d)")
    ui.info(f"Goal: find d so that e*d = 1 (mod phi), i.e. {kp['e']}*d mod {kp['phi']} = 1")
    ui.info(f"Each row keeps:  r = phi*s + e*t   (phi = {kp['phi']}, e = {kp['e']})")
    print()
    ui.info(f"{'q':>8} {'r':>10} {'s':>10} {'t':>10}")
    for row in kp["euclid_steps"]:
        q = "" if row["q"] is None else row["q"]
        ui.info(f"{q:>8} {row['r']:>10} {row['s']:>10} {row['t']:>10}")
    last = kp["euclid_steps"][-2]   # row with r = 1
    print()
    ui.info(f"Row with r = 1:  {kp['phi']}*({last['s']}) + {kp['e']}*({last['t']}) = 1")
    ui.info(f"So d = t mod phi = {last['t']} mod {kp['phi']} = {kp['d']}")
    ui.info(f"Check: e*d mod phi = {kp['e']}*{kp['d']} mod {kp['phi']} = "
            f"{(kp['e'] * kp['d']) % kp['phi']}")


def _pick_primes(state):
    """Challenge 1a: select two primes from a random list."""
    low, high = state.settings["prime_range"]

    # 3 random primes + 3 random non-primes, shuffled.
    primes = set()
    while len(primes) < 3:
        primes.add(rsa.random_prime(low, high))
    traps = set()
    while len(traps) < 3:
        traps.add(rsa.random_composite(low, high))
    numbers = list(primes) + list(traps)
    random.shuffle(numbers)

    ui.story("HQ's random number generator has produced these candidates.")
    ui.story("Only some of them are prime. Select TWO primes to forge your key.")
    print()
    for i, n in enumerate(numbers, 1):
        ui.info(f"  [{i}] {n}")
    print()
    ui.show_time_limit(state)

    hint = ("Divide by small primes 3, 5, 7, 11, 13 ... up to the square root. "
            "If anything divides evenly, it's not prime.")
    view = lambda: _prime_step_view(numbers)

    chosen = []
    timer = ui.Timer(state.settings["time_limit"])
    first_try = True
    while len(chosen) < 2:
        label = "p" if not chosen else "q"
        pick = ui.ask(f"Select {label} (number or list position)", state, hint, view)
        try:
            value = int(pick)
        except ValueError:
            ui.info("Enter a number from the list.")
            continue
        if 1 <= value <= len(numbers):          # allow choosing by position
            value = numbers[value - 1]
        if value not in numbers:
            ui.info("That number is not in the list.")
            continue
        if value in chosen:
            ui.info("p and q must be different primes.")
            continue

        ok, factor = rsa.is_prime(value)
        if ok:
            ui.success(f"{value} is prime.")
            chosen.append(value)
        else:
            ui.fail(f"{value} is NOT prime: {value} = {factor} x {value // factor}")
            ui.penalty(state, f"Stage 1: {value} is not prime")
            first_try = False

    ui.award(state, first_try, "prime_pick", timer, "Stage 1: selected primes", retried=True)
    return chosen[0], chosen[1]


def _pick_e(state, phi):
    """Challenge 1b: choose a valid public exponent e."""
    options = rsa.candidate_exponents(phi)
    ui.story("Now choose your public exponent e. It must satisfy gcd(e, phi(n)) = 1.")
    print()
    for i, (e, _) in enumerate(options, 1):
        ui.info(f"  [{i}] {e}")
    print()
    ui.show_time_limit(state)

    hint = (f"Find gcd(e, {phi}). If e shares any factor with phi(n) "
            f"(e.g. 2, 3, 5 ...), it is invalid.")
    view = lambda: _e_step_view(phi, options)
    values = [e for e, _ in options]

    timer = ui.Timer(state.settings["time_limit"])
    first_try = True
    while True:
        pick = ui.ask("Select e (value or list position)", state, hint, view)
        try:
            value = int(pick)
        except ValueError:
            continue
        if value not in values and 1 <= value <= len(options):
            value = values[value - 1]
        if value not in values:
            ui.info("Choose one of the listed values.")
            continue
        g = rsa.gcd(value, phi)
        if g == 1:
            ui.success(f"gcd({value}, {phi}) = 1, so e = {value} is valid.")
            break
        ui.fail(f"gcd({value}, {phi}) = {g}, not 1. That e has no inverse. Try again.")
        ui.penalty(state, f"Stage 1: e = {value} invalid")
        first_try = False

    ui.award(state, first_try, "e_pick", timer, "Stage 1: chose valid e", retried=True)
    return value


def run(state):
    """Play Stage 1. Fills state.rsa with p, q, n, phi, e, d."""
    t0 = time.time()
    ui.banner("STAGE 1: FORGE YOUR KEYS (RSA Key Generation)",
              "Mission: create a public/private key pair so HQ can send you secrets.")

    p, q = _pick_primes(state)

    ui.section("Calculating n and phi(n)...")
    n, phi = rsa.compute_n_phi(p, q)
    ui.info(f"n      = p x q             = {p} x {q} = {n}")
    ui.info(f"phi(n) = (p-1) x (q-1)     = {p - 1} x {q - 1} = {phi}")
    print()

    e = _pick_e(state, phi)

    kp = rsa.generate_keypair(p, q, e)
    ui.section("Private key (d) calculated!")
    ui.info(f"d = e^-1 mod phi(n) = {kp['d']}   (Extended Euclidean Algorithm)")
    if ui.ask_yes_no("View the Extended Euclidean steps?"):
        _euclid_table(kp)

    print()
    ui.info(color(f"PUBLIC KEY  (n, e) = ({kp['n']}, {kp['e']})", ui.GREEN + ui.BOLD)
            + "   <- anyone can see this")
    ui.info(color(f"PRIVATE KEY (n, d) = ({kp['n']}, {kp['d']})", ui.RED + ui.BOLD)
            + "   <- keep this secret!")
    ui.story("Memorise your private key d. You will need it in Stage 3.")

    state.rsa = kp
    state.stage_times["Stage 1"] = time.time() - t0
    ui.pause()
    return kp
