# CipherCore

Aplikasi keamanan dokumen digital berbasis web dengan AES-256 (proyek UAS Kriptografi, Universitas Dian Nuswantoro). Tema proyek mengembangkan artikel acuan: Baso dan Natalia, "Implementasi Teknik Kriptografi dengan Metode AES 256 untuk Keamanan File", INTEC Vol. 3 No. 3, 2024 (https://doi.org/10.59562/intec.v3i3.5525).

## Status
- Modul kriptografi AES-256-GCM dengan kunci dari password (PBKDF2-HMAC-SHA256): selesai.
- Skrip pengujian tiga skenario, hash SHA-256, dan BER: selesai.
- Notebook eksperimen variasi ukuran berkas (100 KB sampai 50 MB): selesai.
- Aplikasi web (Flask, SQLite): dalam pengerjaan.

## Kebutuhan
- Python 3.9 atau lebih baru
- Dependensi pada `requirements.txt`

## Cara menjalankan
```
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python uji_skenario.py
python uji_skenario.py path\ke\berkas_uji.pdf
jupyter notebook eksperimen.ipynb
```
Di notebook, pilih menu Run All. Berkas uji dibuat otomatis di folder `data_uji/` dan hasil (tabel CSV dan grafik) disimpan di folder `hasil/`. Notebook juga dapat dijalankan di Google Colab dengan mengunggah `crypto.py`, `evaluasi.py`, dan `eksperimen.ipynb` ke satu folder.
Pada Linux atau macOS, aktivasi lingkungan virtual memakai `source venv/bin/activate`.

## Struktur
- `crypto.py`: penurunan kunci, enkripsi, dan dekripsi AES-256-GCM (`enkripsi` dan `dekripsi` untuk byte; `enkripsi_berkas` dan `dekripsi_berkas` untuk berkas di disk dengan format salt, nonce, ciphertext, tag)
- `evaluasi.py`: SHA-256 dan Bit Error Rate (BER)
- `uji_skenario.py`: pengujian skenario normal, password salah, dan ciphertext dimodifikasi
- `eksperimen.ipynb`: eksperimen awal (variasi ukuran berkas, tiga skenario, grafik waktu)

## Perbedaan dari artikel acuan
Artikel memakai AES-256-CBC melalui OpenSSL tanpa autentikasi. Proyek ini memakai AES-256-GCM sesuai Panduan Proyek UAS, sehingga password salah dan data yang diubah ditolak.

## Pustaka pihak ketiga
- PyCryptodome (AES-GCM)
- pandas dan matplotlib (tabel dan grafik pada notebook)
- Pustaka standar Python (`hashlib`, `os`, `time`, `statistics`)

## Catatan keamanan
Seluruh password dan data pada repositori adalah data uji fiktif. Jangan mengunggah kunci, password asli, basis data, atau berkas hasil unggahan (sudah dikecualikan di `.gitignore`).
