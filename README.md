# evidence-pack-builder

Aplikasi web **lokal dan offline** untuk membantu peneliti bug bounty menyusun *evidence pack* yang aman dari **data sintetis saja**: timeline, registri marker, checklist redaksi, manifest hash SHA-256, dan ekspor bundel laporan Markdown dengan gerbang keamanan.

![Tangkapan layar Evidence Pack Builder dengan data seed sintetis](docs/screenshot.png)

*Tangkapan layar asli aplikasi yang berjalan (tab Timeline, data seed sintetis, gerbang ekspor LULUS). Tangkapan lain: [ekspor diblokir](docs/screenshot-export-blocked.png), [ekspor lulus + pratinjau](docs/screenshot-export-ok.png), [registri marker](docs/screenshot-markers.png), [tampilan ponsel](docs/screenshot-mobile.png). Contoh bundel hasil ekspor: [docs/contoh-bundel.md](docs/contoh-bundel.md).*

## Tujuan

Merapikan bukti temuan (misalnya IDOR rekaan) menjadi satu bundel `.md` yang konsisten, tanpa risiko membocorkan kredensial, data pribadi, atau isi file. Aplikasi ini **alat penyusun dokumen**, bukan alat pengujian: ia tidak pernah menghubungi target.

## Aturan keamanan

1. **Hanya data sintetis.** Gunakan host, akun, dan ID rekaan (mis. `example.invalid`).
2. **Tidak ada panggilan jaringan.** Kode tidak memakai `fetch`, XHR, WebSocket, EventSource, maupun `sendBeacon`. CSP di `index.html` menetapkan `connect-src 'none'` dan `default-src 'none'`.
3. **Tidak menerima kredensial/rahasia.** Setiap formulir menolak input yang cocok dengan pola rahasia. Gerbang ekspor memeriksa ulang semua bidang.
4. **Isi file tidak pernah disimpan.** Hashing hanya mencatat nama, ukuran, tipe, waktu ubah terakhir, dan SHA-256.
5. **Tanpa sumber eksternal.** Tidak ada CDN, font, gambar, atau skrip eksternal. Tidak ada dependensi dan tidak ada langkah build.

## Cara menjalankan

Pilihan A, buka langsung: klik dua kali `index.html` (atau buka `file:///…/evidence-pack-builder/index.html` di Chrome, Edge, atau Firefox).

Pilihan B, server statis lokal:

```bash
python3 -m http.server 8080 --bind 127.0.0.1
# lalu buka http://127.0.0.1:8080/
```

Saat pertama dibuka, aplikasi memuat **seed sintetis** yang lolos gerbang ekspor.

## Fitur

| # | Fitur | Ringkas |
| --- | --- | --- |
| 1 | Timeline | Tambah/edit/hapus event (waktu, judul, deskripsi, label sumber, referensi marker). Mode *Urut waktu* dan *Urutan manual* (tombol Naik/Turun). |
| 2 | Registri marker | ID format `MK-001`, label, tipe, catatan lokasi, status redaksi. Validasi ID ganda, pencarian, dan filter status. Dirujuk oleh timeline dan checklist. |
| 3 | Checklist redaksi | Item bawaan + kustom, centang/hapus centang, progres %, tautan ke marker, penghalang yang tersisa ditandai jelas. |
| 4 | Hash file | SHA-256 lokal via Web Crypto. Hanya metadata yang disimpan. Salin hash, hapus catatan. |
| 5 | Ekspor bundel `.md` | Laporan + timeline + marker + status checklist + manifest hash, dengan pratinjau. Diblokir dengan alasan eksplisit bila tidak aman. |
| 6 | Persistensi | `localStorage` (metadata saja), reset ke seed, demo terblokir, impor/ekspor JSON pack dengan pemindaian rahasia. |
| 7 | Banner keamanan & CSP | Banner selalu tampil, CSP ketat `connect-src 'none'`. |
| 8 | UI | Responsif, tab dengan navigasi panah keyboard, fokus terlihat, *empty state*, pesan validasi, mode gelap mengikuti sistem. |

Penjelasan lengkap per fitur ada di [MANUAL.md](MANUAL.md).

## Aturan gerbang ekspor (ringkas)

Ekspor bundel Markdown **diblokir** bila salah satu kondisi berikut terpenuhi, dan setiap alasan ditampilkan:

- ada marker berstatus **Belum diredaksi** atau **Menunggu**;
- ada item checklist yang belum dicentang, atau checklist kosong;
- ada bidang yang tampak berisi rahasia (`password=`, `token=`, `secret=`, `api_key`, `Authorization: Bearer`, header `-----BEGIN … PRIVATE KEY-----`, AWS access key, token GitHub/Slack, JWT, cookie sesi, kredensial di URL, atau string panjang mirip kredensial);
- ada referensi ke marker yang tidak ada, atau ID marker ganda.

Ekspor JSON pack hanya diblokir oleh pemindaian rahasia, sehingga pekerjaan yang belum selesai tetap bisa disimpan.

## Privasi hashing

File dibaca ke memori browser hanya untuk dihitung digest-nya dengan `crypto.subtle.digest('SHA-256', …)`, lalu referensinya dibuang. Isi file tidak masuk ke state, `localStorage`, JSON pack, maupun bundel Markdown. Uji otomatis memastikan catatan hash hanya memiliki kunci `id, name, size, type, lastModified, sha256`.

## Pengujian

Tanpa dependensi, cukup Node.js 20+ (diuji di Node 24):

```bash
npm test
# setara dengan:
node --test tests/*.test.js
```

Hasil saat rilis: **38 tes, 38 lulus, 0 gagal**. Cakupan: deteksi rahasia, pemblokiran ekspor (marker belum diredaksi/menunggu, checklist belum lengkap, bidang berisi rahasia, rujukan rusak), isi bundel yang berhasil, vektor uji SHA-256 (`""`, `"abc"`, 448-bit, satu juta `a`), validasi ID marker ganda, urutan timeline, serta pemeriksaan statis CSP dan ketiadaan API jaringan.

## Struktur

```
index.html      UI + CSP meta
styles.css      gaya (font sistem saja)
core.js         logika murni: deteksi rahasia, gerbang, bundel, hashing, seed
app.js          lapisan DOM (tanpa innerHTML untuk data pengguna)
tests/          node:test (core.test.js, static.test.js)
docs/           tangkapan layar, contoh bundel, skrip E2E Playwright
```

## Keterbatasan

- Deteksi rahasia berbasis pola (heuristik). Ia bisa melewatkan rahasia berformat tak biasa dan bisa salah menandai teks acak panjang. Tetap tinjau manual sebelum mengirim laporan.
- Aplikasi tidak memeriksa isi file (gambar/log) untuk rahasia, karena isi file sengaja tidak disimpan.
- Data hanya ada di `localStorage` browser dan profil tersebut. Menghapus data situs akan menghapusnya, jadi gunakan ekspor JSON untuk cadangan.
- Hashing file sangat besar dibatasi 512 MiB per file karena file dibaca utuh ke memori.
- Pada `file://`, beberapa browser membatasi `navigator.clipboard`; aplikasi memakai cara salin cadangan.
- CSP lewat `<meta>` tidak mendukung `frame-ancestors`; tambahkan lewat header bila di-hosting.

## Lisensi

[MIT](LICENSE)
