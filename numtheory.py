"""Mini RSA: sayılar teorisi fonksiyonları.

Python'un pow(b, e, m) ve pow(a, -1, m) fonksiyonları burada KULLANILMIYOR;
yalnızca testlerde sonuçlarımızı kontrol etmek için kullanılıyor.
"""

from __future__ import annotations


def gcd(a: int, b: int) -> int:
    """Öklid algoritması (Rosen §4.3).

    Fikir: gcd(a, b) = gcd(b, a mod b). Kalan 0 olana kadar devam ederiz;
    sıfırdan önceki son kalan, ortak bölenlerin en büyüğüdür.
    """
    a, b = abs(a), abs(b)
    while b != 0:
        a, b = b, a % b          # (a, b) -> (b, a mod b)
    return a


def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """Genişletilmiş Öklid: (g, s, t) döndürür, öyle ki g = gcd(a, b) = s*a + t*b.

    Elle yaptığımız tablonun aynısı: her adımda kalanı r, bu kalanı
    a ve b cinsinden yazan katsayıları da (s, t) olarak tutarız.
      başlangıç:  a = 1*a + 0*b   ve   b = 0*a + 1*b
      her adımda: yeni_r = eski_r - bölüm * r   (s ve t için de aynı işlem)
    """
    eski_r, r = a, b
    eski_s, s = 1, 0
    eski_t, t = 0, 1
    while r != 0:
        bolum = eski_r // r
        eski_r, r = r, eski_r - bolum * r
        eski_s, s = s, eski_s - bolum * s
        eski_t, t = t, eski_t - bolum * t
    # Döngü bitince eski_r = gcd ve eski_r = eski_s*a + eski_t*b
    return eski_r, eski_s, eski_t


def mod_inverse(a: int, m: int) -> int:
    """a'nın mod m'deki tersi (0..m-1 arasında). gcd(a, m) != 1 ise ValueError.

    Bézout: s*a + t*m = 1 ise, mod m'de t*m kaybolur ve s*a ≡ 1 olur.
    Yani s, a'nın tersidir. s negatif çıkabilir, bu yüzden s mod m alırız.
    """
    g, s, _ = extended_gcd(a, m)
    if g != 1:
        raise ValueError(f"{a} sayısının mod {m} tersi yok (gcd = {g})")
    return s % m


def mod_pow(b: int, e: int, m: int) -> int:
    """b**e mod m, art arda kare alarak (Rosen §4.2). b**e hiç hesaplanmaz.

    e'yi ikili tabanda düşünürüz: örneğin 13 = 1101₂ = 8 + 4 + 1,
    yani b^13 = b^8 * b^4 * b^1. Her adımda tabanın karesini alırız
    (b, b², b⁴, b⁸, ...) ve e'nin o bitindeki değer 1 ise sonuca çarparız.
    Her çarpımdan sonra mod m aldığımız için sayılar hiç büyümez.
    """
    if e < 0:
        # Negatif üs ters gerektirir; döngü hiç çalışmaz ve yanlışlıkla 1 dönerdi
        raise ValueError("üs negatif olamaz")
    if m < 1:
        raise ValueError("modül pozitif olmalı")
    if m == 1:
        return 0
    sonuc = 1
    taban = b % m
    while e > 0:
        if e % 2 == 1:                    # e'nin en sağdaki biti 1 mi?
            sonuc = (sonuc * taban) % m
        taban = (taban * taban) % m       # b -> b² -> b⁴ -> b⁸ ...
        e //= 2                           # bir sonraki bite geç
    return sonuc


def is_prime_trial(n: int) -> bool:
    """Deneme bölmesi: 2, 3, 5, ... ile √n'e kadar böleriz.

    n bileşikse n = a*b yazılır ve a, b'den en az biri √n'den küçük ya da ona eşittir.
    Bu yüzden √n'den büyük bölenlere bakmaya gerek yoktur.
    """
    if n < 2:
        return False
    if n < 4:
        return True                       # 2 ve 3 asal
    if n % 2 == 0:
        return False
    d = 3
    while d * d <= n:                     # d <= √n ile aynı şey, kök almadan
        if n % d == 0:
            return False
        d += 2                            # sadece tek sayıları dene
    return True


def fermat_test(n: int, bases: list[int]) -> bool:
    """Her b tabanı için b**(n-1) ≡ 1 (mod n) ise True ("muhtemelen asal").

    Fermat'nın Küçük Teoremi: n asal ve n ∤ b ise b^(n-1) ≡ 1 (mod n).
    Tersi her zaman doğru değil: 341 = 11*31 (taban 2'de) ve
    561 = 3*11*17 gibi Carmichael sayıları bu testi kandırır.
    """
    for b in bases:
        if mod_pow(b, n - 1, n) != 1:
            return False                  # kesinlikle bileşik
    return True


# --- zayıf anahtarı kırma ------------------------------------------------------

def factor_trial(n: int) -> tuple[int, int]:
    """n = p*q'yu deneme bölmesiyle çarpanlarına ayırır, (p, q) döndürür.

    n küçükse (zayıf anahtar) √n'e kadar denemek saniyeler sürer.
    Gerçek RSA'da n yüzlerce basamaklıdır ve bu yöntem imkânsız hâle gelir;
    RSA'nın güvenliği tam olarak buna dayanır.
    """
    if n < 4:
        # 0, 1, 2, 3 iki çarpana (her ikisi > 1) ayrılamaz; eskiden "1 asal" hatası veriyordu
        raise ValueError(f"{n} iki çarpana ayrılamaz (n >= 4 olmalı)")
    if n % 2 == 0:
        return 2, n // 2
    d = 3
    while d * d <= n:
        if n % d == 0:
            return d, n // d
        d += 2
    raise ValueError(f"{n} asal, çarpanlarına ayrılamaz")
