"""
rsa_core.py - RSA implemented from scratch (no crypto libraries).

RSA in 6 steps:
  1. Pick two primes p and q.
  2. n = p * q                       (the modulus, part of both keys)
  3. phi(n) = (p - 1) * (q - 1)      (Euler's totient of n)
  4. Pick e with 1 < e < phi(n) and gcd(e, phi(n)) = 1   (public exponent)
  5. d = e^-1 mod phi(n)             (private exponent, via Extended Euclid)
  6. Encrypt:  c = m^e mod n         Decrypt:  m = c^d mod n

Public key = (n, e)   Private key = (n, d)

The numbers in this game are small so they're easy to follow. Real RSA uses primes of
1024+ bits each.
"""

import random


# ---------------------------------------------------------------------------
# Prime numbers
# ---------------------------------------------------------------------------

def is_prime(n):
    """
    Check if n is prime using trial division.

    A number n > 1 is prime if no integer from 2 up to sqrt(n) divides it.
    We only need to test up to sqrt(n): if n = a * b and both a and b were
    bigger than sqrt(n), then a * b would be bigger than n.

    Returns (True, None) if prime, or (False, factor) where factor divides n.
    """
    if n < 2:
        return False, None
    if n % 2 == 0:
        return (n == 2), (None if n == 2 else 2)
    i = 3
    while i * i <= n:              # same as i <= sqrt(n), without floats
        if n % i == 0:
            return False, i        # found a divisor -> not prime
        i += 2                     # skip even numbers
    return True, None


def random_prime(low, high):
    """Return a random prime in the range [low, high]."""
    while True:
        candidate = random.randint(low, high)
        if is_prime(candidate)[0]:
            return candidate


def random_composite(low, high):
    """Return a random NON-prime (odd, so it isn't obvious) in [low, high].
    Used to make 'trap' numbers for the prime-picking challenge."""
    while True:
        candidate = random.randint(low, high) | 1   # force odd
        if candidate <= high and not is_prime(candidate)[0]:
            return candidate


# ---------------------------------------------------------------------------
# GCD and the Extended Euclidean Algorithm
# ---------------------------------------------------------------------------

def gcd(a, b):
    """
    Euclidean algorithm: gcd(a, b) = gcd(b, a mod b), until b becomes 0.
    Example: gcd(48, 18) -> gcd(18, 12) -> gcd(12, 6) -> gcd(6, 0) = 6
    """
    while b != 0:
        a, b = b, a % b
    return a


def extended_gcd(a, b):
    """
    Extended Euclidean Algorithm.

    Finds integers x, y such that  a*x + b*y = gcd(a, b).
    If gcd(e, phi) = 1, then e*x + phi*y = 1, so  e*x = 1 (mod phi),
    which means x is the modular inverse of e, i.e. the private key d.

    Iterative table method. Every row keeps the rule
            r = a*s + b*t
    Start with rows (a, 1, 0) and (b, 0, 1). Each new row is
            new = previous_row - q * current_row,   q = previous_r // current_r
    and we stop when r reaches 0. The row before that has r = gcd.

    Returns (g, s, t, steps). steps is a list of table rows for the Step View.
    """
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    steps = [{"q": None, "r": old_r, "s": old_s, "t": old_t},
             {"q": None, "r": r, "s": s, "t": t}]

    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t
        steps.append({"q": q, "r": r, "s": s, "t": t})

    return old_r, old_s, old_t, steps


def mod_inverse(e, phi):
    """
    Compute d such that (e * d) mod phi = 1, using the Extended Euclidean Algorithm.

    Run extended_gcd(phi, e):  phi*s + e*t = 1
    Take both sides mod phi:   e*t = 1 (mod phi)   ->   d = t mod phi

    Returns (d, steps). Raises ValueError if the inverse doesn't exist.
    """
    g, _, t, steps = extended_gcd(phi, e)
    if g != 1:
        raise ValueError(f"No inverse: gcd({e}, {phi}) = {g}, not 1")
    d = t % phi        # t may be negative; bring it into range 0..phi-1
    return d, steps


# ---------------------------------------------------------------------------
# Modular exponentiation (square-and-multiply)
# ---------------------------------------------------------------------------

def mod_pow(base, exponent, modulus):
    """
    Compute (base ^ exponent) mod modulus efficiently.

    Square-and-multiply: read the exponent's bits from right to left.
      - If the current bit is 1, multiply the result by base.
      - Square base for the next bit.
    Reduce mod modulus at every step so the numbers stay small.
    This takes about log2(exponent) steps instead of 'exponent' steps.

    (Equivalent to Python's built-in pow(base, exponent, modulus), but written
    out so the algorithm is visible.)
    """
    result = 1
    base = base % modulus
    while exponent > 0:
        if exponent & 1:                       # lowest bit is 1
            result = (result * base) % modulus
        base = (base * base) % modulus         # square
        exponent >>= 1                         # move to next bit
    return result


# ---------------------------------------------------------------------------
# Key generation helpers
# ---------------------------------------------------------------------------

def compute_n_phi(p, q):
    """n = p*q and phi(n) = (p-1)(q-1)."""
    return p * q, (p - 1) * (q - 1)


def candidate_exponents(phi, count=6, include_invalid=2):
    """
    Build a list of e values for the player to choose from.
    Valid e: 1 < e < phi and gcd(e, phi) = 1.
    A few invalid ones (gcd != 1) are mixed in as a challenge.
    Returns a shuffled list of (e, is_valid).
    """
    common = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 65537]
    valid = [e for e in common if e < phi and gcd(e, phi) == 1]
    # If there are not enough small ones, add random valid values.
    tries = 0
    while len(valid) < count and tries < 10000:
        e = random.randrange(3, phi, 2)
        if gcd(e, phi) == 1 and e not in valid:
            valid.append(e)
        tries += 1

    # Prefer odd invalid values (even ones are too easy to spot, since phi is even)
    invalid = [e for e in range(3, min(phi, 200), 2) if gcd(e, phi) != 1]
    if len(invalid) < include_invalid:
        invalid = [e for e in range(3, min(phi, 200)) if gcd(e, phi) != 1]

    chosen = random.sample(valid, min(count - include_invalid, len(valid)))
    chosen = [(e, True) for e in chosen]
    if invalid:
        chosen += [(e, False) for e in random.sample(invalid, min(include_invalid, len(invalid)))]
    random.shuffle(chosen)
    return chosen


def generate_keypair(p, q, e):
    """Full key generation for chosen p, q, e. Returns dict with all values."""
    n, phi = compute_n_phi(p, q)
    d, steps = mod_inverse(e, phi)
    return {"p": p, "q": q, "n": n, "phi": phi, "e": e, "d": d, "euclid_steps": steps}


# ---------------------------------------------------------------------------
# Encrypt / decrypt
# ---------------------------------------------------------------------------

def rsa_encrypt_int(m, e, n):
    """c = m^e mod n   (requires 0 <= m < n)"""
    if not 0 <= m < n:
        raise ValueError(f"message value {m} must be smaller than n = {n}")
    return mod_pow(m, e, n)


def rsa_decrypt_int(c, d, n):
    """m = c^d mod n"""
    return mod_pow(c, d, n)


def rsa_encrypt_bytes(data, e, n):
    """
    Encrypt data byte by byte with the public key (n, e).
    Each byte is a number 0..255, so n must be > 255.
    Used to send the 8-byte DES key safely.
    Returns a list of integers (one ciphertext number per byte).
    """
    if n <= 255:
        raise ValueError("n must be greater than 255 to encrypt byte by byte")
    return [rsa_encrypt_int(b, e, n) for b in data]


def rsa_decrypt_bytes(cipher_list, d, n):
    """
    Decrypt a list of RSA ciphertext numbers with the private key (n, d).
    Returns bytes. With a WRONG d, a value may decrypt to a number > 255;
    we keep only the low 8 bits so the result still shows as (wrong) bytes.
    """
    return bytes(rsa_decrypt_int(c, d, n) & 0xFF for c in cipher_list)
