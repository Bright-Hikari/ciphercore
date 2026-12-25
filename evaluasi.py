import hashlib

POTONGAN = 1024 * 1024


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hitung_ber(asli: bytes, hasil: bytes) -> float:
    panjang = max(len(asli), len(hasil))
    if panjang == 0:
        return 0.0
    pendek = min(len(asli), len(hasil))
    bit_salah = 0
    for i in range(0, pendek, POTONGAN):
        a = int.from_bytes(asli[i:i + POTONGAN], "big")
        b = int.from_bytes(hasil[i:i + POTONGAN], "big")
        bit_salah += bin(a ^ b).count("1")
    bit_salah += abs(len(asli) - len(hasil)) * 8
    return bit_salah / (panjang * 8)
