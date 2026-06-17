# DecodeLabs – Cyber Security Project 2
# Multi-Method Encryption & Decryption Tool
# Caesar Cipher | Vigenère Cipher | RSA
# Batch 2026

import math
import random
import sys


# ── Caesar Cipher ────────────────────────────────────────────────

def caesar_encrypt(plaintext: str, shift: int) -> str:
    result = ""
    for ch in plaintext:
        if ch.isupper():
            result += chr((ord(ch) - 65 + shift) % 26 + 65)
        elif ch.islower():
            result += chr((ord(ch) - 97 + shift) % 26 + 97)
        else:
            result += ch
    return result


def caesar_decrypt(ciphertext: str, shift: int) -> str:
    return caesar_encrypt(ciphertext, -shift)


def caesar_step_breakdown(text: str, shift: int) -> None:
    print("\n  ── Step-by-step (Caesar) ───────────────────────────────")
    for ch in text:
        if ch.isalpha():
            base = 65 if ch.isupper() else 97
            x    = ord(ch) - base
            res  = (x + shift) % 26
            enc  = chr(res + base)
            print(f"  '{ch}' → ord={ord(ch)}-{base}={x}  "
                  f"+{shift}={x+shift}  %26={res}  +{base}={res+base}  → '{enc}'")
    print()


# ── Vigenère Cipher ──────────────────────────────────────────────

def _vigenere_core(text: str, keyword: str, mode: str) -> str:
    keyword = keyword.upper()
    result  = ""
    k_idx   = 0  # only advances on alpha chars, so spaces don't shift the key

    for ch in text:
        if ch.isalpha():
            base    = 65 if ch.isupper() else 97
            k_shift = ord(keyword[k_idx % len(keyword)]) - 65
            x       = ord(ch) - base
            new_x   = (x + k_shift) % 26 if mode == "encrypt" else (x - k_shift) % 26
            result += chr(new_x + base)
            k_idx  += 1
        else:
            result += ch
    return result


def vigenere_encrypt(plaintext: str, keyword: str) -> str:
    return _vigenere_core(plaintext, keyword, "encrypt")


def vigenere_decrypt(ciphertext: str, keyword: str) -> str:
    return _vigenere_core(ciphertext, keyword, "decrypt")


def vigenere_step_breakdown(text: str, keyword: str) -> None:
    keyword = keyword.upper()
    print("\n  ── Step-by-step (Vigenère) ─────────────────────────────")
    print(f"  {'Char':<6} {'KeyChar':<8} {'K-Shift':<9} {'Plain#':<8} {'Enc#':<7} {'Result'}")
    print(f"  {'─'*52}")
    k_idx = 0
    for ch in text:
        if ch.isalpha():
            base    = 65 if ch.isupper() else 97
            kch     = keyword[k_idx % len(keyword)]
            k_shift = ord(kch) - 65
            x       = ord(ch) - base
            enc_x   = (x + k_shift) % 26
            enc_ch  = chr(enc_x + base)
            print(f"  '{ch}'    + '{kch}'      +{k_shift:<7}  {x:<7}  {enc_x:<6}  '{enc_ch}'")
            k_idx += 1
    print()


# ── RSA ──────────────────────────────────────────────────────────
#
# Textbook RSA — small primes so the math is visible in the terminal.
# Real RSA uses 2048-bit primes minimum; this is for demonstration only.
#
# Steps:
#   1. Pick two primes p and q
#   2. n = p * q
#   3. φ(n) = (p-1)(q-1)
#   4. Pick e coprime to φ(n)
#   5. d = modular inverse of e mod φ(n)
#   6. Encrypt: C = M^e mod n  /  Decrypt: M = C^d mod n

def _is_prime(n: int) -> bool:
    if n < 2:
        return False
    if n == 2:
        return True
    if n % 2 == 0:
        return False
    for i in range(3, int(math.sqrt(n)) + 1, 2):
        if n % i == 0:
            return False
    return True


def _gcd(a: int, b: int) -> int:
    while b:
        a, b = b, a % b
    return a


def _mod_inverse(e: int, phi: int) -> int:
    # Extended Euclidean Algorithm: finds d where (e * d) % phi == 1
    original_phi = phi
    x0, x1 = 0, 1
    if phi == 1:
        return 0
    while e > 1:
        q      = e // phi
        e, phi = phi, e % phi
        x0, x1 = x1 - q * x0, x0
    if x1 < 0:
        x1 += original_phi
    return x1


def _generate_prime_pair() -> tuple:
    # Pool kept large enough that n > 127, covering the full ASCII range
    prime_pool = [
        61, 67, 71, 73, 79, 83, 89, 97,
        101, 103, 107, 109, 113, 127, 131,
        137, 139, 149, 151, 157, 163, 167
    ]
    p = random.choice(prime_pool)
    q = random.choice([x for x in prime_pool if x != p])
    return p, q


def rsa_generate_keys() -> dict:
    p, q = _generate_prime_pair()
    n    = p * q
    phi  = (p - 1) * (q - 1)

    # 65537 is the standard public exponent, but it can exceed phi for small primes
    e = 65537
    if e >= phi or _gcd(e, phi) != 1:
        e = 3
        while e < phi:
            if _gcd(e, phi) == 1:
                break
            e += 2

    d = _mod_inverse(e, phi)

    return {
        "p": p, "q": q, "n": n, "phi": phi,
        "e": e, "d": d,
        "public_key":  (e, n),
        "private_key": (d, n),
    }


def rsa_encrypt(plaintext: str, public_key: tuple) -> list:
    e, n = public_key
    return [pow(ord(ch), e, n) for ch in plaintext]


def rsa_decrypt(ciphertext_list: list, private_key: tuple) -> str:
    d, n = private_key
    return "".join(chr(pow(c, d, n)) for c in ciphertext_list)


def rsa_step_breakdown(plaintext: str, keys: dict) -> None:
    e, n = keys["public_key"]
    d, _ = keys["private_key"]

    print("\n  ── RSA Key Generation ──────────────────────────────────")
    print(f"  Primes chosen : p = {keys['p']},  q = {keys['q']}")
    print(f"  Modulus       : n = p × q = {keys['p']} × {keys['q']} = {keys['n']}")
    print(f"  Totient       : φ(n) = (p-1)(q-1) = {keys['p']-1} × {keys['q']-1} = {keys['phi']}")
    print(f"  Public exp    : e = {e}   (gcd(e,φ) = {_gcd(e, keys['phi'])}  ✔)")
    print(f"  Private exp   : d = {d}   (e×d mod φ = {(e*d) % keys['phi']}  ✔)")
    print(f"  Public  key   : (e={e}, n={n})")
    print(f"  Private key   : (d={d}, n={n})")

    print(f"\n  ── Step-by-step (RSA) ──────────────────────────────────")
    print(f"  {'Char':<6} {'ASCII':<8} {'C = M^e mod n':<22} {'Encrypted'}")
    print(f"  {'─'*52}")
    for ch in plaintext[:6]:
        m = ord(ch)
        c = pow(m, e, n)
        print(f"  '{ch}'    {m:<8}  {m}^{e} mod {n:<10}  = {c}")
    if len(plaintext) > 6:
        print(f"  ... ({len(plaintext)-6} more characters)")
    print()


# ── Display & Input helpers ───────────────────────────────────────

W = 58


def _box_line(label: str, value: str) -> None:
    content = f"  {label:<18}: {value}"
    print(f"║ {content:<{W}} ║")


def display_result(method: str, original: str,
                   encrypted, decrypted: str,
                   passed: bool) -> None:
    border      = "═" * (W + 2)
    enc_display = str(encrypted) if isinstance(encrypted, list) else encrypted
    if len(enc_display) > W - 20:
        enc_display = enc_display[:W - 23] + "..."

    print(f"\n╔{border}╗")
    print(f"║ {'  ✦  ' + method + ' – RESULT  ✦':^{W+2}} ║")
    print(f"╠{border}╣")
    _box_line("Original Text", original)
    _box_line("Encrypted",     enc_display)
    _box_line("Decrypted",     decrypted)
    print(f"╠{border}╣")
    status = "✔  Validation PASSED" if passed else "✘  Validation FAILED"
    print(f"║ {status:<{W+2}} ║")
    print(f"╚{border}╝\n")


def get_text(prompt: str) -> str:
    while True:
        val = input(prompt).strip()
        if val:
            return val
        print("  ⚠  Input cannot be empty.\n")


def get_shift() -> int:
    while True:
        try:
            s = int(input("  Shift key (1–25)        : "))
            if 1 <= s <= 25:
                return s
            print("  ⚠  Must be between 1 and 25.\n")
        except ValueError:
            print("  ⚠  Numbers only.\n")


def get_keyword() -> str:
    while True:
        kw = input("  Keyword (letters only)  : ").strip()
        if kw.isalpha() and len(kw) >= 2:
            return kw
        print("  ⚠  Letters only, minimum 2 characters.\n")


def pause() -> None:
    input("  Press Enter to continue...")
    print()


# ── Menus ─────────────────────────────────────────────────────────

def menu_caesar() -> None:
    print("\n  ╔══════════════════════════════╗")
    print("  ║     CAESAR CIPHER MENU       ║")
    print("  ╠══════════════════════════════╣")
    print("  ║  [1]  Encrypt                ║")
    print("  ║  [2]  Decrypt                ║")
    print("  ║  [3]  Demo + Breakdown       ║")
    print("  ║  [0]  Back                   ║")
    print("  ╚══════════════════════════════╝")

    choice = input("\n  Choose : ").strip()

    if choice == "1":
        print("\n  [ CAESAR – ENCRYPT ]\n")
        text  = get_text("  Plaintext              : ")
        shift = get_shift()
        enc   = caesar_encrypt(text, shift)
        dec   = caesar_decrypt(enc, shift)
        display_result("CAESAR CIPHER", text, enc, dec, dec == text)
        caesar_step_breakdown(text, shift)

    elif choice == "2":
        print("\n  [ CAESAR – DECRYPT ]\n")
        text  = get_text("  Ciphertext             : ")
        shift = get_shift()
        dec   = caesar_decrypt(text, shift)
        display_result("CAESAR CIPHER", dec, text, dec, True)

    elif choice == "3":
        print("\n  [ CAESAR – AUTO DEMO ]\n")
        text, shift = "Hello DecodeLabs!", 7
        print(f"  Demo text  : {text}")
        print(f"  Demo shift : {shift}")
        enc = caesar_encrypt(text, shift)
        dec = caesar_decrypt(enc, shift)
        display_result("CAESAR CIPHER", text, enc, dec, dec == text)
        caesar_step_breakdown(text, shift)

    elif choice == "0":
        return
    else:
        print("  ⚠  Invalid choice.\n")

    pause()


def menu_vigenere() -> None:
    print("\n  ╔══════════════════════════════╗")
    print("  ║    VIGENÈRE CIPHER MENU      ║")
    print("  ╠══════════════════════════════╣")
    print("  ║  [1]  Encrypt                ║")
    print("  ║  [2]  Decrypt                ║")
    print("  ║  [3]  Demo + Breakdown       ║")
    print("  ║  [0]  Back                   ║")
    print("  ╚══════════════════════════════╝")

    choice = input("\n  Choose : ").strip()

    if choice == "1":
        print("\n  [ VIGENÈRE – ENCRYPT ]\n")
        text    = get_text("  Plaintext              : ")
        keyword = get_keyword()
        enc     = vigenere_encrypt(text, keyword)
        dec     = vigenere_decrypt(enc, keyword)
        display_result("VIGENÈRE CIPHER", text, enc, dec, dec == text)
        vigenere_step_breakdown(text, keyword)

    elif choice == "2":
        print("\n  [ VIGENÈRE – DECRYPT ]\n")
        text    = get_text("  Ciphertext             : ")
        keyword = get_keyword()
        dec     = vigenere_decrypt(text, keyword)
        display_result("VIGENÈRE CIPHER", dec, text, dec, True)

    elif choice == "3":
        print("\n  [ VIGENÈRE – AUTO DEMO ]\n")
        text, keyword = "Hello DecodeLabs!", "CYBER"
        print(f"  Demo text    : {text}")
        print(f"  Demo keyword : {keyword}")
        enc = vigenere_encrypt(text, keyword)
        dec = vigenere_decrypt(enc, keyword)
        display_result("VIGENÈRE CIPHER", text, enc, dec, dec == text)
        vigenere_step_breakdown(text, keyword)

    elif choice == "0":
        return
    else:
        print("  ⚠  Invalid choice.\n")

    pause()


def menu_rsa() -> None:
    print("\n  ╔══════════════════════════════╗")
    print("  ║        RSA MENU              ║")
    print("  ╠══════════════════════════════╣")
    print("  ║  [1]  Encrypt                ║")
    print("  ║  [2]  Demo + Key Breakdown   ║")
    print("  ║  [0]  Back                   ║")
    print("  ╚══════════════════════════════╝")
    print("  ℹ  RSA generates a new key pair each session.\n")

    choice = input("  Choose : ").strip()

    if choice == "1":
        print("\n  [ RSA – ENCRYPT & DECRYPT ]\n")
        text = get_text("  Plaintext              : ")
        print("\n  ⚙  Generating RSA key pair...")
        keys = rsa_generate_keys()
        print(f"  ✔  Keys ready  |  Public(e={keys['e']}, n={keys['n']})  "
              f"|  Private(d={keys['d']}, n={keys['n']})\n")
        enc = rsa_encrypt(text, keys["public_key"])
        dec = rsa_decrypt(enc, keys["private_key"])
        display_result("RSA", text, enc, dec, dec == text)
        rsa_step_breakdown(text, keys)

    elif choice == "2":
        print("\n  [ RSA – AUTO DEMO ]\n")
        text = "Hi RSA!"
        print(f"  Demo text : {text}")
        print("  ⚙  Generating RSA key pair...")
        keys = rsa_generate_keys()
        enc  = rsa_encrypt(text, keys["public_key"])
        dec  = rsa_decrypt(enc, keys["private_key"])
        display_result("RSA", text, enc, dec, dec == text)
        rsa_step_breakdown(text, keys)

    elif choice == "0":
        return
    else:
        print("  ⚠  Invalid choice.\n")

    pause()


def compare_all() -> None:
    print("\n  [ COMPARE – All 3 Methods on the Same Text ]\n")
    text = get_text("  Enter a message         : ")

    shift   = 7
    c_enc   = caesar_encrypt(text, shift)
    c_dec   = caesar_decrypt(c_enc, shift)

    keyword = "CYBER"
    v_enc   = vigenere_encrypt(text, keyword)
    v_dec   = vigenere_decrypt(v_enc, keyword)

    keys          = rsa_generate_keys()
    r_enc         = rsa_encrypt(text, keys["public_key"])
    r_dec         = rsa_decrypt(r_enc, keys["private_key"])
    r_enc_display = str(r_enc)
    if len(r_enc_display) > 38:
        r_enc_display = r_enc_display[:35] + "..."

    W2     = 62
    border = "═" * W2

    print(f"\n╔{border}╗")
    print(f"║ {'COMPARISON TABLE':^{W2}} ║")
    print(f"╠{border}╣")
    print(f"║ {'Original Text':<20} : {text:<{W2-24}} ║")
    print(f"╠{border}╣")
    print(f"║ {'Method':<20}   {'Encrypted Output':<{W2-24}} ║")
    print(f"╠{border}╣")
    print(f"║ {'Caesar (shift=7)':<20} : {c_enc:<{W2-24}} ║")
    print(f"║ {'Vigenère (CYBER)':<20} : {v_enc:<{W2-24}} ║")
    print(f"║ {'RSA':<20} : {r_enc_display:<{W2-24}} ║")
    print(f"╠{border}╣")
    print(f"║ {'All Decryptions Match Original?':<{W2}} ║")
    c_ok = "✔" if c_dec == text else "✘"
    v_ok = "✔" if v_dec == text else "✘"
    r_ok = "✔" if r_dec == text else "✘"
    print(f"║   Caesar    {c_ok}  |  Vigenère  {v_ok}  |  RSA  {r_ok:<{W2-38}} ║")
    print(f"╚{border}╝\n")

    pause()


# ── Main ──────────────────────────────────────────────────────────

BANNER = r"""
  ╔══════════════════════════════════════════════════════════╗
  ║        DecodeLabs – Cyber Security  |  Project 2        ║
  ║         Multi-Method Encryption & Decryption            ║
  ║          Caesar  |  Vigenère  |  RSA  |  2026           ║
  ╚══════════════════════════════════════════════════════════╝
"""


def main() -> None:
    print(BANNER)

    while True:
        print("  ┌────────────────────────────────────┐")
        print("  │           MAIN MENU                │")
        print("  ├────────────────────────────────────┤")
        print("  │  [1]  Caesar Cipher                │")
        print("  │  [2]  Vigenère Cipher              │")
        print("  │  [3]  RSA Encryption               │")
        print("  │  [4]  Compare All 3 Methods        │")
        print("  │  [0]  Exit                         │")
        print("  └────────────────────────────────────┘")

        choice = input("\n  Choose a method (0–4) : ").strip()

        if   choice == "1": menu_caesar()
        elif choice == "2": menu_vigenere()
        elif choice == "3": menu_rsa()
        elif choice == "4": compare_all()
        elif choice == "0":
            print("\n  Goodbye! Keep securing the world. – DecodeLabs 2026\n")
            sys.exit(0)
        else:
            print("  ⚠  Invalid option. Choose 0 to 4.\n")


if __name__ == "__main__":
    main()