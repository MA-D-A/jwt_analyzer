# JWT Analyzer

Bedah JWT tanpa library JWT. Decode, cek klaim, verifikasi tanda tangan, dan probe celah — semuanya ditulis manual supaya cara kerjanya kelihatan.

Dependensi: **stdlib + `cryptography`** saja. Tidak ada `python-jose`, tidak ada `PyJWT`.

## Cara pakai singkat

```bash
python3 make_tokens.py          # bikin samples/ + keys/
python3 cli.py demo             # semua sample, sekaligus
```

Perintah satu per satu:

```bash
python3 cli.py parse   samples/hs256_valid.txt
python3 cli.py analyze samples/hs256_expired.txt
python3 cli.py verify  samples/hs256_valid.txt --key my-256-bit-secret-for-testing
python3 cli.py verify  samples/rs256_valid.txt --key-file samples/keys/rsa_public.pem
python3 cli.py verify  samples/es256_valid.txt  --key-file samples/keys/ec_public.pem
python3 cli.py probe   samples/alg_none.txt
python3 cli.py probe   samples/hs256_weak.txt --wordlist wordlist.txt
python3 cli.py probe   samples/hs256_confused.txt --key-file samples/keys/rsa_public.pem
python3 cli.py probe   samples/kid_traversal.txt
python3 cli.py probe   samples/hs256_no_exp.txt
```

`<token>` bisa berupa token langsung, **path file**, atau `-` untuk stdin. Tambah `--json` untuk output mesin, `--no-color` kalau terminal tidak berwarna.

## Subcommand

| perintah | yang dikerjakan |
|---|---|
| `parse` | pecah 3 segmen, decode base64url, tampilkan signing input |
| `analyze` | parse + evaluasi klaim (`exp`/`nbf`/`iat`) terhadap jam |
| `verify` | verifikasi tanda tangan HS/RS/PS/ES (`--key` untuk HMAC, `--key-file` untuk PEM) |
| `probe` | 7 pemeriksaan celah, dengan alasan tiap temuan |
| `demo` | jalankan semua sample |

Exit code: `verify` → 1 kalau tidak valid; `probe` → 2 kalau ada critical/high.

## File

| file | isi |
|---|---|
| `analyzer.py` | base64url, parser, tabel klaim, status waktu |
| `verify.py` | HMAC / RSA / RSA-PSS / ECDSA, loader PEM, dispatcher |
| `probes.py` | alg-none, alg-confusion, kid-injection, weak-HMAC, no-exp, jwk/jku, claim-type |
| `cli.py` | argumen, tampilan berwarna, 5 subcommand |
| `make_tokens.py` | generator sample + keypair RSA/EC |
| `tests/test_analyzer.py` | 32 tes; `python3 tests/test_analyzer.py` atau `pytest` |
| `learn/01..06` | materi bertahap (struktur → base64url → HMAC → RSA/EC → klaim → serangan) |
| `wordlist_hints.md` | kategori kata untuk wordlist weak-HMAC |
| `samples/` | token hasil `make_tokens.py` (dibuat, bukan ditulis tangan) |

## Jalur belajar

Baca `learn/01_struktur.md` dulu, lalu jalankan satu perintah di "Latihan sesi" paling bawah file itu. Urutannya:

1. `parse` → kenapa `signing_input` base64url, bukan JSON
2. decode manual → kapan padding hilang
3. `verify --key` → percobaan secret lemah
4. `verify --key-file` → kenapa RSA pakai public key
5. `analyze` → status `exp`/`nbf`/`iat`
6. `probe` → sebab tiap celah

Tiap file materi berakhir dengan 3 pertanyaan; jawabannya ada di bagian paling bawah (diikutkan buat pengecekan diri).

## Catatan teknis

- **Algoritma dipilih dari `header.alg`** di `verify.verify()` — sama seperti server naif, dan justru karena itu `probe` bisa menunjukkan kenapa itu berbahaya. Untuk verifikasi produksi, kunci algoritma di konfigurasi.
- **ECDSA JWS = R||S mentah**, bukan DER. `_raw_to_der` mengonversi; ES512 memakai 66 byte per sisi (kurva P-521 dibulatkan ke atas).
- **Perbandingan HMAC pakai `compare_digest`**, bukan `==` (timing attack).
- **JWE (5 segmen) ditolak** dengan pesan jelas, bukan di-decode sebagai JWS.
- **`skew` default 60 detik** pada `analyze`, bisa diubah `--skew`.

## Batas

Alat ini kerja pada satu token yang kamu beri. Ia tidak memanggil `https://<host>/.well-known/jwks.json`, tidak menguji server, tidak mengirim HTTP apa pun. `alg_confusion` hanya menguji hipotesis dengan public key yang kamu sediakan.
