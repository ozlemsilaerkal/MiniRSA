# Mini RSA

A small RSA implementation in plain Python, written from scratch to show how the number theory behind RSA works. No crypto libraries are used: gcd, modular inverses and fast modular exponentiation are all implemented by hand.

I started this code for a Discrete Mathematics course assignment and kept developing it from there.

## Quick start

```bash
python main.py --data data    # key generation, decryption, signatures, primality checks, breaking a weak key
python -m pytest              # runs the tests
```

Requires Python 3.11+. Only the standard library is used (pytest for the tests).

## Files

| File | What it does |
| --- | --- |
| `numtheory.py` | Euclidean algorithm, extended Euclidean algorithm, modular inverse, fast modular exponentiation, trial division, Fermat test, trial-division factoring |
| `rsa.py` | Key generation, text encoding/decoding, encryption, decryption, signing, verification, breaking a weak key |
| `main.py` | Runs every step on a data folder and prints the results |
| `tests/test_rsa.py` | Tests, checked against Python's built-in `pow` |
| `data/rsa_data.json` | Primes `p`, `q`, exponent `e`, a ciphertext, and a weak public key with its own ciphertext |

## Text encoding

A = 00, B = 01, …, Z = 25, space = 26. Text is split into blocks of 4 characters (the last block is padded with spaces), and each block is read as one 8-digit number: "HELP" → 07041115. Every block must be smaller than n.

## What it shows

- **Keys:** n = pq, φ = (p − 1)(q − 1), d = e⁻¹ mod φ, so d · e ≡ 1 (mod φ).
- **Correctness:** decryption returns every message M with 0 ≤ M < n (checked on 1000 random messages).
- **Signatures:** S = M^d mod n, verified with S^e mod n = M.
- **Primality:** the Fermat test is fooled by 341 = 11 · 31 (base 2) and by Carmichael numbers such as 561 = 3 · 11 · 17.
- **Weak keys:** if n is small, factoring it by trial division gives p and q, then d, then the plaintext. Real RSA is safe only because n is too large to factor.
