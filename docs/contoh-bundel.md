# IDOR pada endpoint pesanan (contoh sintetis)

> **DATA SINTETIS** — Bundel ini disusun dengan evidence-pack-builder secara offline. Tidak berisi isi file, kredensial, atau rahasia asli. Tidak ada target yang dihubungi.

| Bidang | Nilai |
| --- | --- |
| Program | Program Contoh Sintetis (example.invalid) |
| Peneliti (alias) | peneliti-sintetis |
| Severity | high |
| Dibuat | 2026-12-22T14:52:27.994Z |
| Skema | evidence-pack-builder/v1 |

## 1. Ringkasan

Contoh sintetis: endpoint /api/orders/{id} di app.example.invalid mengembalikan pesanan milik akun lain ketika ID diganti. Semua nilai di laporan ini rekaan.

## 2. Dampak

Pada skenario rekaan, penyerang terautentikasi dapat membaca detail pesanan pengguna lain (nama produk, status pengiriman). Tidak ada data asli yang terlibat.

### Catatan

Bukti dikumpulkan di lab lokal dengan akun uji A dan B yang fiktif.

## 3. Timeline

| # | Waktu | Judul | Sumber | Marker |
| --- | --- | --- | --- | --- |
| 1 | 2024-05-01T09:00:00 | Lab lokal disiapkan | Catatan lab | — |
| 2 | 2024-05-01T09:20:00 | Pesanan dibuat oleh akun B | Proxy log (sintetis) | MK-002 |
| 3 | 2024-05-01T09:45:00 | Akun A meminta pesanan milik B | Proxy log (sintetis) | MK-001, MK-002, MK-003 |
| 4 | 2024-05-01T09:46:00 | Respons memuat data akun B | Screenshot shot-02.png | MK-004, MK-005 |
| 5 | 2024-05-01T10:10:00 | Bukti di-hash | evidence-pack-builder | — |

### 3.1 Lab lokal disiapkan — 2024-05-01T09:00:00

- Sumber: Catatan lab

Dua akun uji fiktif (A dan B) dibuat di lingkungan lab sintetis.

### 3.2 Pesanan dibuat oleh akun B — 2024-05-01T09:20:00

- Sumber: Proxy log (sintetis)
- Marker: MK-002 (ID pesanan korban)

Akun B membuat satu pesanan contoh. ID pesanan dicatat sebagai MK-002.

### 3.3 Akun A meminta pesanan milik B — 2024-05-01T09:45:00

- Sumber: Proxy log (sintetis)
- Marker: MK-001 (Endpoint pesanan), MK-002 (ID pesanan korban), MK-003 (Header sesi akun uji)

Akun A mengirim GET ke endpoint pesanan dengan ID milik B. Header sesi sudah diredaksi.

### 3.4 Respons memuat data akun B — 2024-05-01T09:46:00

- Sumber: Screenshot shot-02.png
- Marker: MK-004 (Screenshot respons), MK-005 (Email akun B)

Server merespons 200 dengan detail pesanan B. Email diganti placeholder.

### 3.5 Bukti di-hash — 2024-05-01T10:10:00

- Sumber: evidence-pack-builder

File bukti sintetis di-hash SHA-256 secara lokal di browser.


## 4. Registri Marker

| ID | Label | Tipe | Lokasi | Status redaksi |
| --- | --- | --- | --- | --- |
| MK-001 | Endpoint pesanan | endpoint | Request baris 1: GET /api/orders/\[ORDER-ID\] | Sudah diredaksi |
| MK-002 | ID pesanan korban | identifier | Path parameter, diganti ORDER-XXXX | Sudah diredaksi |
| MK-003 | Header sesi akun uji | header | Request header sesi, nilai dihapus total | Sudah diredaksi |
| MK-004 | Screenshot respons | screenshot | shot-02.png, area email diburamkan | Sudah diredaksi |
| MK-005 | Email akun B | response | Body respons field "email", diganti user-b@example.invalid | Sudah diredaksi |

## 5. Status Checklist Redaksi

Progres: **7/7 (100%)**

- [x] Semua kredensial, cookie, dan header otorisasi dihapus dari bukti — marker MK-003
- [x] Data pribadi (nama, email, telepon) pihak ketiga disamarkan
- [x] Hostname, IP internal, dan ID akun diganti placeholder
- [x] Screenshot diperiksa: tidak ada info sensitif tersisa — marker MK-004
- [x] Hash file bukti dicatat dan diverifikasi
- [x] Laporan dibaca ulang sesuai kebijakan program
- [x] Nomor pesanan contoh diganti ORDER-XXXX — marker MK-002 _(kustom)_

## 6. Manifest Hash (SHA-256)

Hanya metadata yang dicatat. Isi file tidak pernah disimpan, diunggah, atau disertakan.

| Nama file | Ukuran | Tipe | Terakhir diubah (UTC) | SHA-256 |
| --- | --- | --- | --- | --- |
| contoh-request.txt | 3 B (3 B) | text/plain | 2024-05-01T09:50:00.000Z | `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad` |
| kosong.log | 0 B (0 B) | text/plain | 2024-05-01T09:55:00.000Z | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |

```text
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  contoh-request.txt
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  kosong.log
```

---
_Gerbang ekspor lulus: semua marker sudah diredaksi, checklist lengkap, dan tidak ada pola rahasia terdeteksi._
