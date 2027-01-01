import os
from hashlib import pbkdf2_hmac

from Crypto.Cipher import AES

VERSI = "v2"

ITERASI_PBKDF2 = 600_000
UKURAN_KUNCI = 32
UKURAN_SALT = 16
UKURAN_NONCE = 12
UKURAN_TAG = 16


class DekripsiGagal(Exception):
    pass


class InputTidakValid(ValueError):
    pass


def _periksa_password(password):
    if not isinstance(password, str):
        raise InputTidakValid("Password harus berupa teks.")
    if password == "":
        raise InputTidakValid("Password tidak boleh kosong.")


def _periksa_data(data):
    if not isinstance(data, (bytes, bytearray)):
        raise InputTidakValid("Data harus berupa bytes.")


def _periksa_salt_nonce(salt, nonce):
    if not isinstance(salt, (bytes, bytearray)) or len(salt) != UKURAN_SALT:
        raise InputTidakValid("Salt tidak valid.")
    if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != UKURAN_NONCE:
        raise InputTidakValid("Nonce tidak valid.")


def turunkan_kunci(password: str, salt: bytes) -> bytes:
    _periksa_password(password)
    return pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, ITERASI_PBKDF2, dklen=UKURAN_KUNCI
    )


def enkripsi(data: bytes, password: str):
    _periksa_data(data)
    _periksa_password(password)
    salt = os.urandom(UKURAN_SALT)
    nonce = os.urandom(UKURAN_NONCE)
    kunci = turunkan_kunci(password, salt)
    cipher = AES.new(kunci, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(bytes(data))
    return salt, nonce, ciphertext + tag


def dekripsi(blob: bytes, password: str, salt: bytes, nonce: bytes) -> bytes:
    _periksa_data(blob)
    _periksa_password(password)
    _periksa_salt_nonce(salt, nonce)
    if len(blob) < UKURAN_TAG:
        raise DekripsiGagal("Data terenkripsi tidak valid.")
    ciphertext, tag = bytes(blob[:-UKURAN_TAG]), bytes(blob[-UKURAN_TAG:])
    kunci = turunkan_kunci(password, bytes(salt))
    cipher = AES.new(kunci, AES.MODE_GCM, nonce=bytes(nonce))
    try:
        return cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError:
        raise DekripsiGagal("Password salah atau data terenkripsi telah berubah.")


def _periksa_path(path_masuk: str, path_keluar: str):
    if os.path.abspath(path_masuk) == os.path.abspath(path_keluar):
        raise InputTidakValid("Berkas keluaran tidak boleh sama dengan berkas masukan.")


def enkripsi_berkas(path_masuk: str, path_keluar: str, password: str) -> None:
    _periksa_path(path_masuk, path_keluar)
    with open(path_masuk, "rb") as f:
        data = f.read()
    salt, nonce, blob = enkripsi(data, password)
    with open(path_keluar, "wb") as f:
        f.write(salt + nonce + blob)


def dekripsi_berkas(path_masuk: str, path_keluar: str, password: str) -> None:
    _periksa_path(path_masuk, path_keluar)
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
