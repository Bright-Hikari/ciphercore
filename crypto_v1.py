import os
from hashlib import pbkdf2_hmac

from Crypto.Cipher import AES

ITERASI_PBKDF2 = 600_000
UKURAN_KUNCI = 32
UKURAN_SALT = 16
UKURAN_NONCE = 12
UKURAN_TAG = 16


class DekripsiGagal(Exception):
    pass


def turunkan_kunci(password: str, salt: bytes) -> bytes:
    return pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, ITERASI_PBKDF2, dklen=UKURAN_KUNCI
    )


def enkripsi(data: bytes, password: str):
    salt = os.urandom(UKURAN_SALT)
    nonce = os.urandom(UKURAN_NONCE)
    kunci = turunkan_kunci(password, salt)
    cipher = AES.new(kunci, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return salt, nonce, ciphertext + tag


def dekripsi(blob: bytes, password: str, salt: bytes, nonce: bytes) -> bytes:
    if len(blob) < UKURAN_TAG:
        raise DekripsiGagal("Data terenkripsi tidak valid.")
    ciphertext, tag = blob[:-UKURAN_TAG], blob[-UKURAN_TAG:]
    kunci = turunkan_kunci(password, salt)
    cipher = AES.new(kunci, AES.MODE_GCM, nonce=nonce)
    try:
        return cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError:
        raise DekripsiGagal("Password salah atau data terenkripsi telah berubah.")


def enkripsi_berkas(path_masuk: str, path_keluar: str, password: str) -> None:
    with open(path_masuk, "rb") as f:
        data = f.read()
    salt, nonce, blob = enkripsi(data, password)
    with open(path_keluar, "wb") as f:
        f.write(salt + nonce + blob)


def dekripsi_berkas(path_masuk: str, path_keluar: str, password: str) -> None:
    with open(path_masuk, "rb") as f:
        isi = f.read()
    if len(isi) < UKURAN_SALT + UKURAN_NONCE + UKURAN_TAG:
        raise DekripsiGagal("Berkas terenkripsi tidak valid.")
    salt = isi[:UKURAN_SALT]
    nonce = isi[UKURAN_SALT:UKURAN_SALT + UKURAN_NONCE]
    blob = isi[UKURAN_SALT + UKURAN_NONCE:]
    data = dekripsi(blob, password, salt, nonce)
    with open(path_keluar, "wb") as f:
        f.write(data)
