"""Tests for numtheory.py and rsa.py. Run from the project folder:  python -m pytest

Python's built-in pow is used here only to check our own implementations.
"""

import random

import numtheory as nt
import rsa


def test_gcd_and_bezout():
    assert nt.gcd(252, 198) == 18
    g, s, t = nt.extended_gcd(252, 198)
    assert g == 18 and s * 252 + t * 198 == 18


def test_mod_inverse():
    assert nt.mod_inverse(3, 7) == 5
    assert nt.mod_inverse(17, 3120) == pow(17, -1, 3120)


def test_mod_pow():
    assert nt.mod_pow(7, 222, 11) == 5
    assert nt.mod_pow(2, 100, 39) == 16
    rng = random.Random(1)
    for _ in range(100):
        b, e, m = rng.randrange(10 ** 6), rng.randrange(10 ** 6), rng.randrange(2, 10 ** 6)
        assert nt.mod_pow(b, e, m) == pow(b, e, m)


def test_primality():
    assert nt.is_prime_trial(97) and not nt.is_prime_trial(91)
    assert nt.fermat_test(341, [2])          # 341 = 11 * 31 fools base 2
    assert not nt.fermat_test(341, [3])
    assert nt.fermat_test(561, [2, 5, 7])    # 561 = 3 * 11 * 17 is a Carmichael number


def test_encoding():
    assert rsa.encode("HELP") == [7041115]
    assert rsa.decode(rsa.encode("HELLO WORLD")) == "HELLO WORLD"


def test_roundtrip_and_signature():
    public, private = rsa.make_keys(10007, 10009, 65537)
    blocks = rsa.encode("DISCRETE MATH")
    assert rsa.decrypt(rsa.encrypt(blocks, public), private) == blocks
    assert rsa.verify(blocks, rsa.sign(blocks, private), public)


# --- Kenar durumlar ve hata kontrolleri ----------------------------------------

import pytest


def test_gcd_kenar_durumlar():
    assert nt.gcd(17, 0) == 17          # gcd(a, 0) = a
    assert nt.gcd(13, 7) == 1           # aralarında asal
    assert nt.gcd(-12, 18) == 6         # negatif sayı


def test_mod_inverse_yoksa_hata():
    with pytest.raises(ValueError):
        nt.mod_inverse(6, 9)            # gcd(6, 9) = 3, ters yok


def test_elle_hesapladigimiz_ornek():
    # Elle hesaplanan örnek: 5^13 mod 7 = 5
    assert nt.mod_pow(5, 13, 7) == 5


def test_mod_pow_negatif_us_hata():
    with pytest.raises(ValueError):
        nt.mod_pow(3, -1, 7)


def test_d_kere_e_bir_verir():
    # Teori: d*e ≡ 1 (mod (p-1)(q-1))
    p, q, e = 41243, 94559, 65537
    _, (_, d) = rsa.make_keys(p, q, e)
    assert d * e % ((p - 1) * (q - 1)) == 1


def test_gecersiz_karakter():
    with pytest.raises(ValueError):
        rsa.encode("ŞİFRE")             # Türkçe karakter kodlanamaz


def test_yanlis_imza_reddedilir():
    public, private = rsa.make_keys(10007, 10009, 65537)
    blocks = rsa.encode("HELLO")
    sig = rsa.sign(blocks, private)
    sig[0] += 1                         # imzayı boz
    assert not rsa.verify(blocks, sig, public)


def test_zayif_anahtar_kirilir():
    # Küçük bir anahtar üret, sadece açık anahtardan kırmaya çalış
    public, private = rsa.make_keys(1009, 1013, 17)
    n, e = public
    cipher = rsa.encrypt([123456], public)
    p, q, d, blocks = rsa.break_weak_key(n, e, cipher)
    assert p * q == n and d == private[1] and blocks == [123456]


def test_n_den_buyuk_blok_reddedilir():
    public, private = rsa.make_keys(1009, 1013, 17)   # n = 1022117
    with pytest.raises(ValueError):
        rsa.encrypt([public[0]], public)              # M = n olamaz
    with pytest.raises(ValueError):
        rsa.sign([7041115], private)                  # "HELP" > n


def test_factor_trial_kucuk_ve_asal():
    assert nt.factor_trial(35161421) == (5351, 6571)
    for n in (1, 2, 3, 97):
        with pytest.raises(ValueError):
            nt.factor_trial(n)
