import os
import sys
import time

from crypto import DekripsiGagal, dekripsi, enkripsi, turunkan_kunci
from evaluasi import hitung_ber, sha256_hex

PASSWORD_UJI = "PasswordUji-Fiktif-123"
PASSWORD_SALAH = "PasswordSalah-456"


def ambil_data():
    if len(sys.argv) > 1:
        with open(sys.argv[1], "rb") as f:
            return f.read(), sys.argv[1]
    return os.urandom(1024 * 1024), "data acak 1 MB"


def main():
    data, sumber = ambil_data()
    print("Sumber data       :", sumber)
    print("Ukuran asli       :", len(data), "byte")
    print("SHA-256 asli      :", sha256_hex(data))
    print()

    mulai = time.perf_counter()
    salt, nonce, blob = enkripsi(data, PASSWORD_UJI)
    waktu_enkripsi = time.perf_counter() - mulai

    mulai = time.perf_counter()
    turunkan_kunci(PASSWORD_UJI, salt)
    waktu_kdf = time.perf_counter() - mulai

    print("Sebelum (16 byte awal, hex):", data[:16].hex())
    print("Sesudah (16 byte awal, hex):", blob[:16].hex())
    print("Ukuran terenkripsi:", len(blob), "byte (selisih", len(blob) - len(data), "byte)")
    print("Waktu enkripsi    : %.4f detik (turunan kunci saja: %.4f detik)" % (waktu_enkripsi, waktu_kdf))
    print()

    print("Skenario 1: kredensial benar")
    mulai = time.perf_counter()
    hasil = dekripsi(blob, PASSWORD_UJI, salt, nonce)
    waktu_dekripsi = time.perf_counter() - mulai
    print("  Waktu dekripsi  : %.4f detik" % waktu_dekripsi)
    print("  SHA-256 hasil   :", sha256_hex(hasil))
    print("  SHA-256 sama    :", sha256_hex(hasil) == sha256_hex(data))
    print("  BER             :", hitung_ber(data, hasil))
    lulus1 = hasil == data
    print("  Status          :", "LULUS" if lulus1 else "GAGAL")
    print()

    print("Skenario 2: password salah")
    try:
        dekripsi(blob, PASSWORD_SALAH, salt, nonce)
        lulus2 = False
        print("  Dekripsi berhasil (tidak diharapkan)")
    except DekripsiGagal as e:
        lulus2 = True
        print("  Ditolak:", e)
    print("  Status          :", "LULUS" if lulus2 else "GAGAL")
    print()

    print("Skenario 3: ciphertext dimodifikasi")
    rusak = bytearray(blob)
    rusak[len(rusak) // 2] ^= 0x01
    try:
        dekripsi(bytes(rusak), PASSWORD_UJI, salt, nonce)
        lulus3 = False
        print("  Dekripsi berhasil (tidak diharapkan)")
    except DekripsiGagal as e:
        lulus3 = True
        print("  Ditolak:", e)
    print("  Status          :", "LULUS" if lulus3 else "GAGAL")


if __name__ == "__main__":
    main()
