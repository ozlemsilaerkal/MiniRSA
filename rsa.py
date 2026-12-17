"""Mini RSA: anahtarlar, kodlama, şifreleme, şifre çözme ve imza.

Metin kodlama (Rosen §4.6): A=00, B=01, ..., Z=25, boşluk=26. Metni 4 karakterlik
bloklara ayırırız, son bloğu boşlukla doldururuz ve her bloğu 8 basamaklı tek bir
sayı olarak okuruz: "HELP" -> 07 04 11 15 -> 7041115. Her blok n'den küçük olmalıdır.
"""

from __future__ import annotations

import numtheory as nt

ALFABE = "ABCDEFGHIJKLMNOPQRSTUVWXYZ "   # indeks = kod: A=0, ..., Z=25, boşluk=26
BLOK = 4                                  # bir blokta kaç karakter var


def make_keys(p: int, q: int, e: int) -> tuple[tuple[int, int], tuple[int, int]]:
    """(açık anahtar (n, e), gizli anahtar (n, d)) döndürür.

    n = p*q, φ = (p-1)(q-1) ve d, e'nin mod φ'deki tersi, yani d*e ≡ 1 (mod φ).
    """
    n = p * q
    phi = (p - 1) * (q - 1)
    d = nt.mod_inverse(e, phi)            # gcd(e, φ) != 1 ise ValueError verir
    return (n, e), (n, d)


def encode(text: str) -> list[int]:
    """Metin (büyük harfler ve boşluk) -> blok sayıları listesi."""
    text = text.upper()
    for harf in text:
        if harf not in ALFABE:
            raise ValueError(f"'{harf}' kodlanamaz: sadece A-Z ve boşluk kullanılabilir")
    # Uzunluk 4'ün katı olana kadar sona boşluk ekle
    while len(text) % BLOK != 0:
        text += " "
    bloklar = []
    for i in range(0, len(text), BLOK):
        parca = text[i:i + BLOK]                          # örneğin "HELP"
        sayi = 0
        for harf in parca:
            sayi = sayi * 100 + ALFABE.index(harf)        # her harf 2 basamak kaplar
        bloklar.append(sayi)
    return bloklar


def decode(blocks: list[int]) -> str:
    """Blok sayıları listesi -> metin (sondaki dolgu boşlukları silinir)."""
    text = ""
    for sayi in blocks:
        parca = ""
        for _ in range(BLOK):
            kod = sayi % 100                  # en sağdaki 2 basamak = son harf
            parca = ALFABE[kod] + parca       # harfi başa ekle (sağdan sola okuyoruz)
            sayi //= 100
        text += parca
    return text.rstrip(" ")


def _blok_kontrol(blocks: list[int], n: int) -> None:
    """RSA sadece 0 <= M < n için doğru çalışır; daha büyük blok sessizce bozulur."""
    for m in blocks:
        if not 0 <= m < n:
            raise ValueError(f"blok {m} aralık dışında: 0 <= M < n = {n} olmalı")


def encrypt(blocks: list[int], public_key: tuple[int, int]) -> list[int]:
    """Her M bloğu için C = M^e mod n."""
    n, e = public_key
    _blok_kontrol(blocks, n)
    return [nt.mod_pow(m, e, n) for m in blocks]


def decrypt(blocks: list[int], private_key: tuple[int, int]) -> list[int]:
    """Her C bloğu için M = C^d mod n."""
    n, d = private_key
    return [nt.mod_pow(c, d, n) for c in blocks]


def sign(blocks: list[int], private_key: tuple[int, int]) -> list[int]:
    """İmza: her blok gizli anahtarla üs alınır, S = M^d mod n.

    d'yi sadece biz bildiğimiz için bu imzayı sadece biz üretebiliriz.
    """
    n, d = private_key
    _blok_kontrol(blocks, n)
    return [nt.mod_pow(m, d, n) for m in blocks]


def verify(blocks: list[int], signature: list[int], public_key: tuple[int, int]) -> bool:
    """İmzayı açık anahtarla doğrular: S^e mod n mesaj bloklarını geri veriyorsa True.

    Herkes e'yi bildiği için herkes doğrulayabilir.
    """
    n, e = public_key
    if len(blocks) != len(signature):
        return False
    return all(nt.mod_pow(s, e, n) == m for s, m in zip(signature, blocks))


# --- zayıf anahtarı kırma ------------------------------------------------------

def break_weak_key(n: int, e: int, blocks: list[int]) -> tuple[int, int, int, list[int]]:
    """Zayıf anahtarı kırar: n'yi çarpanlarına ayır, d'yi bul, mesajı çöz.

    Sadece açık anahtarı (n, e) bilen biri, n küçükse p ve q'yu bulabilir.
    p ve q'yu bilen biri φ'yi, φ'yi bilen biri de d'yi hesaplayabilir.
    (p, q, d, çözülmüş bloklar) döndürür.
    """
    p, q = nt.factor_trial(n)
    _, (_, d) = make_keys(p, q, e)
    return p, q, d, decrypt(blocks, (n, d))
