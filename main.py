"""Mini RSA: run every step on a data folder.

    python main.py --data data            # the key data in data/
"""

import argparse
import json
import random
from pathlib import Path

import numtheory as nt
import rsa


def task(title, fn, *args):
    print(f"\n=== {title} ===")
    try:
        fn(*args)
    except NotImplementedError as e:
        print(f"[skipped] not implemented: {e}")


def keys(d: dict):
    print(f"p = {d['p']} prime: {nt.is_prime_trial(d['p'])}")
    print(f"q = {d['q']} prime: {nt.is_prime_trial(d['q'])}")
    (n, e), (_, dd) = rsa.make_keys(d["p"], d["q"], d["e"])
    print(f"n = {n}, e = {e}, d = {dd}")
    print(f"check d*e mod (p-1)(q-1) = {dd * e % ((d['p'] - 1) * (d['q'] - 1))}")


def decrypt_given(d: dict):
    public, private = rsa.make_keys(d["p"], d["q"], d["e"])
    print("plaintext:", rsa.decode(rsa.decrypt(d["ciphertext"], private)))


def roundtrip(d: dict):
    public, private = rsa.make_keys(d["p"], d["q"], d["e"])
    n = public[0]
    rng = random.Random(0)
    msgs = [rng.randrange(n) for _ in range(1000)]
    ok = rsa.decrypt(rsa.encrypt(msgs, public), private) == msgs
    print(f"decryption returns 1000 random messages M < n: {ok}")


def own_message_and_signature(d: dict):
    public, private = rsa.make_keys(d["p"], d["q"], d["e"])
    message = "BREAK MY ENCRYPTION IF YOU CAN"
    blocks = rsa.encode(message)
    cipher = rsa.encrypt(blocks, public)
    print("encrypted:", cipher)
    print("decrypted:", rsa.decode(rsa.decrypt(cipher, private)))
    sig = rsa.sign(blocks, private)
    print("signature valid:", rsa.verify(blocks, sig, public))


def fermat(_d: dict):
    for n in (341, 561, 1105, 97):
        print(n, "trial division:", nt.is_prime_trial(n), " Fermat base 2:", nt.fermat_test(n, [2]))


def weak_key(d: dict):
    # Sadece açık anahtar (n, e) verilmiş; n'yi çarpanlarına ayırıp mesajı çözüyoruz
    w = d["weak_key"]
    p, q, dd, blocks = rsa.break_weak_key(w["n"], w["e"], w["ciphertext"])
    print(f"n = {w['n']} = {p} * {q}")
    print(f"d = {dd}")
    print("plaintext:", rsa.decode(blocks))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", default="data", help="data folder (default: data)")
    dosya = Path(ap.parse_args().data) / "rsa_data.json"
    if not dosya.is_file():
        ap.error(f"{dosya} bulunamadı. rsa_data.json içeren klasörü --data ile verin, "
                 f"ör. python main.py --data data")
    data = json.loads(dosya.read_text(encoding="utf-8"))
    task("Key generation", keys, data)
    task("Decrypt the ciphertext in the data", decrypt_given, data)
    task("Theory check: decryption returns every message", roundtrip, data)
    task("Encrypt and sign your own message", own_message_and_signature, data)
    task("Theory check: the Fermat test and pseudoprimes", fermat, data)
    task("Break the weak key", weak_key, data)


if __name__ == "__main__":
    main()
