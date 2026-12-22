# Manual Pengguna: evidence-pack-builder

Manual ini menjelaskan setiap bagian aplikasi, aturan gerbang ekspor, privasi hashing, cara pengujian, dan keterbatasan.

## 1. Tujuan

evidence-pack-builder membantu peneliti bug bounty menyusun *evidence pack* (paket bukti) yang rapi dan aman dari **data sintetis**. Hasil akhirnya adalah satu file Markdown berisi laporan, timeline, registri marker, status checklist redaksi, dan manifest hash SHA-256.

## 2. Aturan keamanan

| Aturan | Penerapan teknis |
| --- | --- |
| Hanya data sintetis | Banner permanen di atas halaman; seed memakai `example.invalid` dan akun fiktif. |
| Tidak menghubungi target | Tidak ada `fetch`/XHR/WebSocket/EventSource/`sendBeacon` di kode. CSP `connect-src 'none'`. Diverifikasi oleh `tests/static.test.js`. |
| Tidak menerima kredensial | Setiap formulir (laporan, event, marker, checklist) menolak teks yang cocok dengan pola rahasia. Impor JSON yang mengandung pola rahasia ditolak. Nama file yang mengandung pola rahasia tidak dicatat. |
| Isi file tidak disimpan | Hanya metadata + SHA-256 yang masuk state. `sanitizePack` membuang semua bidang tak dikenal sebelum menyimpan atau mengekspor. |
| Tanpa sumber eksternal | CSP `default-src 'none'`, `script-src 'self'`, `style-src 'self'`, `font-src 'none'`, `object-src 'none'`, `base-uri 'none'`, `form-action 'none'`. Tidak ada skrip/gaya inline. |

## 3. Cara menjalankan

1. Unduh atau clone repositori.
2. Buka `index.html` langsung di browser, **atau** jalankan server statis lokal:
   ```bash
   python3 -m http.server 8080 --bind 127.0.0.1
   ```
   lalu buka `http://127.0.0.1:8080/`.
3. Tidak perlu instalasi, build, atau koneksi internet.

## 4. Tata letak

- **Banner kuning** di atas: pengingat aturan keamanan.
- **Pil status** di kanan atas: `Gerbang ekspor: LULUS` (hijau) atau `DIBLOKIR (n)` (merah).
- **Tab**: Laporan, Timeline, Marker, Checklist, Hash File, Ekspor, Data. Gunakan tombol panah kiri/kanan, Home, dan End untuk berpindah tab dengan keyboard.
- **Panel Ringkasan** di kanan (di atas pada layar kecil): jumlah event, marker yang sudah diredaksi, progres checklist, jumlah file di-hash, dan daftar penghalang ekspor.

## 5. Fitur

### 5.1 Laporan

Isi judul, program (sintetis), alias peneliti, severity, ringkasan, dampak, dan catatan. Klik **Simpan laporan**. Judul wajib diisi. Bidang yang berisi pola rahasia ditolak dengan pesan validasi.

### 5.2 Timeline

- **Tambah event**: isi waktu (`datetime-local`, detik opsional), judul (wajib), label sumber, deskripsi, dan centang marker yang terkait.
- **Edit**: klik *Edit* pada event; formulir terisi dan tombol menjadi *Simpan perubahan*. *Batal edit* mengembalikan formulir.
- **Hapus**: klik *Hapus*, lalu konfirmasi.
- **Urut waktu**: tampilan kronologis. Bila dua event memiliki waktu sama, urutan manual menjadi pemecah seri.
- **Urutan manual**: tampilkan urutan manual dan gunakan tombol **Naik**/**Turun** untuk menyusun ulang.
- Tag marker berwarna sesuai status redaksinya; merah bila marker tidak dikenal.
- Bundel ekspor selalu memakai urutan waktu.

### 5.3 Registri marker

- **ID** wajib berformat `MK-` diikuti 3–6 digit (mis. `MK-001`). Huruf kecil otomatis dijadikan kapital. Formulir menyarankan ID berikutnya.
- **Validasi ID ganda**: ID yang sudah dipakai ditolak (tanpa membedakan huruf besar/kecil). Saat mengedit, marker boleh mempertahankan ID-nya sendiri. Bila ID diubah, semua rujukan di timeline dan checklist ikut diperbarui.
- **Tipe**: endpoint, parameter, header, screenshot, log, request, response, identifier, lainnya.
- **Status redaksi**: *Belum diredaksi*, *Menunggu*, *Sudah diredaksi*. Status bisa diubah langsung dari tabel.
- **Cari & filter**: cari berdasarkan ID, label, tipe, lokasi; filter per status.
- Kolom **Dirujuk** menunjukkan berapa event dan item checklist yang memakai marker. Menghapus marker yang dirujuk meminta konfirmasi dan membersihkan rujukannya.

### 5.4 Checklist redaksi

- Enam item **bawaan** (tidak bisa dihapus, teks tidak bisa diubah, tetapi marker bisa ditautkan) dan item **kustom** (bisa diedit/dihapus).
- Centang untuk menandai selesai. Bilah progres menunjukkan persentase dan `selesai/total`.
- Item yang belum selesai ditandai **Penghalang** dengan garis merah di kiri; pil di kepala kartu menunjukkan jumlah penghalang tersisa.
- Setiap item bisa ditautkan ke satu marker; tag menunjukkan status redaksi marker tersebut.

### 5.5 Hash file

- Klik **Pilih file…** atau seret file ke area putus-putus. Bisa banyak file sekaligus.
- SHA-256 dihitung di browser dengan Web Crypto (`crypto.subtle.digest`).
- Tabel manifest menampilkan nama, ukuran, tipe, waktu ubah terakhir (UTC), dan hash.
- **Salin** menyalin hash ke clipboard; **Hapus** menghapus catatan hash.
- Batas 512 MiB per file.

### 5.6 Ekspor bundel Markdown

- Tab **Ekspor** menampilkan status gerbang beserta alasan yang dikelompokkan.
- Bila lulus: **Unduh bundel .md**, **Salin Markdown**, dan pratinjau aktif.
- Bila diblokir: tombol unduh/salin dinonaktifkan dan pratinjau tidak dibuat. Fungsi `buildMarkdownBundle` juga melempar error bila dipanggil pada state yang diblokir, sehingga tidak ada jalur ekspor yang melewati gerbang.
- Isi bundel: judul + pemberitahuan DATA SINTETIS, tabel metadata, ringkasan, dampak, catatan, tabel + detail timeline (kronologis), registri marker, status checklist (`[x]`/`[ ]`), manifest hash (tabel + blok format `sha256sum`).
- Teks pengguna di-escape (`|`, `<`, `>`, backtick, dll.) agar tidak merusak tabel atau menyisipkan HTML.
- Nama file: `<judul-slug>-<YYYY-MM-DD>.md`.

### 5.7 Data: persistensi, reset, impor/ekspor

- Semua perubahan disimpan otomatis ke `localStorage` (kunci `evidence-pack-builder.state.v1`). Yang disimpan hanya laporan, timeline, marker, checklist, dan metadata hash.
- **Reset ke seed sintetis (lolos gerbang)**: memuat contoh aman yang lolos gerbang ekspor.
- **Muat demo terblokir**: memuat contoh dengan 1 marker *Menunggu*, 1 marker *Belum diredaksi*, 2 item checklist belum selesai, dan satu string pola rahasia **palsu** (`password=CONTOH-PALSU-bukan-rahasia`) untuk memperlihatkan gerbang yang diblokir.
- **Kosongkan semua**: menghapus data dan menyisakan checklist bawaan.
- **Unduh pack .json**: diblokir bila ada pola rahasia. Marker/checklist yang belum selesai tetap boleh disimpan.
- **Impor pack .json**: maksimal 5 MiB. File divalidasi dan disanitasi (hanya bidang dikenal; marker dengan ID tidak valid/ganda dan hash yang bukan SHA-256 dilewati dengan peringatan). Impor yang mengandung pola rahasia ditolak dan data saat ini tidak berubah.

## 6. Aturan gerbang ekspor

| Jenis | Kondisi yang memblokir | Contoh pesan |
| --- | --- | --- |
| Marker | Status selain *Sudah diredaksi*; ID ganda | `Marker MK-003 (…) berstatus "Menunggu" — harus "Sudah diredaksi".` |
| Checklist | Item belum dicentang; checklist kosong | `Item checklist belum selesai: "…".` |
| Rahasia | Pola rahasia di bidang laporan, timeline, marker, checklist, atau nama/tipe file | `Kemungkinan rahasia di Timeline #3 (…) › description: Penetapan password …` |
| Rujukan | Event/item checklist merujuk marker yang tidak ada | `Event "…" merujuk marker tidak dikenal MK-999.` |

Pola rahasia yang dideteksi:

- `password=`, `passwd=`, `pwd:`, `pass=`
- `token=`, `access_token=`, `auth_token:` …
- `secret=`, `client_secret=`
- `api_key`, `apikey`, `api-key`, `api key:`
- `Authorization: Bearer|Basic|Token`, `Bearer <token panjang>`
- `-----BEGIN … PRIVATE KEY-----` (RSA, EC, OPENSSH, PGP, dll.)
- AWS access key ID (`AKIA…`/`ASIA…`), token GitHub (`ghp_…`, `github_pat_…`), token Slack (`xox?-…`)
- JWT (`eyJ….….…`)
- `Cookie:`/`Set-Cookie:` dengan nilai panjang
- Kredensial di URL (`skema://user:pass@host`)
- String ≥ 32 karakter dengan huruf besar, huruf kecil, dan angka serta ≥ 12 karakter unik. Digest heksadesimal (MD5/SHA-1/SHA-256/SHA-512) dikecualikan.

Potongan nilai yang ditampilkan di pesan selalu disamarkan (mis. `passwo…(9 karakter)`), sehingga nilai lengkapnya tidak muncul di UI.

## 7. Privasi hashing

1. File dipilih lewat `<input type="file">` atau drag-and-drop.
2. `file.arrayBuffer()` membaca isi ke variabel lokal, `crypto.subtle.digest('SHA-256', …)` menghitung digest, lalu referensi ke buffer dibuang.
3. Yang disimpan hanya `{ id, name, size, type, lastModified, sha256 }`.
4. Isi file tidak pernah dikirim (tidak ada API jaringan, CSP `connect-src 'none'`), tidak disimpan di `localStorage`, tidak ada di JSON pack, dan tidak ada di bundel Markdown.

Uji `hashFileMetadata returns metadata only` dan `never includes file contents or unknown fields` memverifikasi poin 3 dan 4.

## 8. Pengujian

```bash
npm test            # atau: node --test tests/*.test.js
```

- `tests/core.test.js`: deteksi rahasia (positif, negatif, penyamaran), gerbang ekspor (marker belum diredaksi/menunggu, checklist belum lengkap/kosong, rahasia di berbagai bidang, rujukan rusak, demo terblokir), gerbang JSON, isi bundel, urutan kronologis di bundel, tidak ada isi file di bundel, escaping, nama file, vektor SHA-256 (`""`, `"abc"`, 448-bit, 1.000.000 × `a`), metadata hash, validasi marker (ID ganda, format, enum), helper marker, sanitasi impor, pengurutan dan reorder timeline, progres checklist.
- `tests/static.test.js`: tidak ada API jaringan, CSP ketat dengan `connect-src 'none'`, tidak ada URL eksternal/skrip inline/gaya inline/handler inline, tidak ada `innerHTML`/`eval`.

Hasil saat rilis: **38 tes, 38 lulus**.

Verifikasi browser end-to-end dilakukan dengan Playwright (skrip di `docs/e2e-flow.playwright.js`): menambah/mengedit/menghapus/menyusun ulang event, menolak input rahasia, menolak ID marker ganda, filter marker, item checklist kustom, hashing file `abc` (hash `ba7816bf…`), gerbang diblokir, reset seed, unduh `.md` dan `.json`, serta pemblokiran ekspor JSON pada demo terblokir. Hasilnya: tanpa error konsol, dan satu-satunya permintaan hanyalah empat file lokal (`index.html`, `styles.css`, `core.js`, `app.js`).

## 9. Keterbatasan

- Deteksi rahasia bersifat heuristik: bisa ada positif palsu (teks acak panjang) maupun negatif palsu (format rahasia yang tidak dikenal). Tinjauan manual tetap wajib.
- Isi screenshot/log tidak dipindai karena isi file sengaja tidak disimpan. Pastikan redaksi file dilakukan sebelum di-hash.
- Data terikat pada browser dan profil yang dipakai; hapus data situs akan menghapusnya. Simpan cadangan dengan ekspor JSON.
- Batas 512 MiB per file untuk hashing (file dibaca utuh ke memori).
- Clipboard dapat dibatasi pada `file://`; tersedia cara salin cadangan, atau salin manual dari pratinjau.
- CSP lewat `<meta>` tidak mendukung `frame-ancestors`, `report-uri`, atau `sandbox`; tambahkan lewat header HTTP bila aplikasi di-hosting.
- Waktu event disimpan sebagai waktu lokal tanpa zona waktu; tuliskan zona waktu di deskripsi bila perlu.
