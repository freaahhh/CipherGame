"""
test_crypto.py - checks that our own DES and RSA give correct results.

Run:   py test_crypto.py

The brief allows built-in crypto libraries ONLY to verify results. So if
pycryptodome is installed (py -m pip install pycryptodome) we also compare
against it. Without it, we still check against official test vectors.
"""

import os
import random

import des_core as des
import rsa_core as rsa

passed = failed = 0


def check(name, condition):
    global passed, failed
    if condition:
        passed += 1
        print(f"  PASS  {name}")
    else:
        failed += 1
        print(f"  FAIL  {name}")


print("\n== RSA ==")
check("is_prime on known primes", all(rsa.is_prime(p)[0] for p in [2, 3, 5, 17, 61, 97, 101, 7919]))
check("is_prime rejects non-primes", not any(rsa.is_prime(n)[0] for n in [0, 1, 4, 9, 21, 91, 561, 7917]))
check("gcd(48, 18) = 6", rsa.gcd(48, 18) == 6)
check("mod_pow matches pow()", all(rsa.mod_pow(b, e, m) == pow(b, e, m)
                                   for b, e, m in [(4, 13, 497), (65, 17, 3233), (123, 2753, 3233)]))
kp = rsa.generate_keypair(61, 53, 17)
check("textbook example p=61 q=53 e=17 -> n=3233, d=2753", kp["n"] == 3233 and kp["d"] == 2753)
check("encrypt 65 -> 2790 -> decrypt 65",
      rsa.rsa_encrypt_int(65, 17, 3233) == 2790 and rsa.rsa_decrypt_int(2790, 2753, 3233) == 65)

ok = True
for _ in range(200):
    p = rsa.random_prime(17, 2999)
    q = rsa.random_prime(17, 2999)
    if p == q or p * q <= 255:
        continue
    phi = (p - 1) * (q - 1)
    e = next(e for e, valid in rsa.candidate_exponents(phi) if valid)
    k = rsa.generate_keypair(p, q, e)
    key = os.urandom(8)
    enc = rsa.rsa_encrypt_bytes(key, k["e"], k["n"])
    if (k["e"] * k["d"]) % phi != 1 or rsa.rsa_decrypt_bytes(enc, k["d"], k["n"]) != key:
        ok = False
        print(f"    problem with p={p} q={q} e={e}")
check("200 random key pairs: e*d mod phi = 1 and DES key round-trips", ok)
check("Python pow(e, -1, phi) agrees with our mod_inverse",
      all(rsa.mod_inverse(e, phi)[0] == pow(e, -1, phi) for e, phi in [(17, 3120), (7, 160), (65537, 3016)]))


print("\n== DES ==")
key = bytes.fromhex("133457799BBCDFF1")
subkeys, _ = des.generate_subkeys(key)
check("K1 = 1B02EFFC7072 (standard worked example)", des.bits_to_hex(subkeys[0]) == "1B02EFFC7072")
check("K16 = CB3D8B0E17F5", des.bits_to_hex(subkeys[15]) == "CB3D8B0E17F5")
out, _ = des.encrypt_block(des.hex_to_bits("0123456789ABCDEF"), subkeys)
check("encrypt 0123456789ABCDEF -> 85E813540F0AB405", des.bits_to_hex(out) == "85E813540F0AB405")
back, _ = des.decrypt_block(out, subkeys)
check("decrypt back to 0123456789ABCDEF", des.bits_to_hex(back) == "0123456789ABCDEF")
check("S1('011011') = 5", des.sbox_lookup(1, "011011") == 5)
check("PKCS#7 pads 'HELLO' with 03 03 03", des.pkcs7_pad(b"HELLO") == b"HELLO\x03\x03\x03")
check("PKCS#7 adds full block for 8 bytes", des.pkcs7_pad(b"12345678") == b"12345678" + b"\x08" * 8)

ok = True
for _ in range(50):
    k = os.urandom(8)
    iv = os.urandom(8)
    msg = os.urandom(random.randint(0, 40))
    for mode in ("ECB", "CBC"):
        c, _ = des.des_encrypt(msg, k, mode, iv)
        if des.des_decrypt(c, k, mode, iv) != msg:
            ok = False
check("50 random messages round-trip in ECB and CBC", ok)

try:
    from Crypto.Cipher import DES as LibDES
    from Crypto.Util.Padding import pad
    ok = True
    for _ in range(50):
        k = os.urandom(8)
        iv = os.urandom(8)
        msg = os.urandom(random.randint(1, 40))
        ours_ecb, _ = des.des_encrypt(msg, k, "ECB")
        ours_cbc, _ = des.des_encrypt(msg, k, "CBC", iv)
        lib_ecb = LibDES.new(k, LibDES.MODE_ECB).encrypt(pad(msg, 8))
        lib_cbc = LibDES.new(k, LibDES.MODE_CBC, iv).encrypt(pad(msg, 8))
        if ours_ecb != lib_ecb or ours_cbc != lib_cbc:
            ok = False
    check("matches pycryptodome DES (ECB + CBC), 50 random tests", ok)
except ImportError:
    print("  SKIP  pycryptodome not installed (py -m pip install pycryptodome to compare)")

print(f"\n{passed} passed, {failed} failed")
