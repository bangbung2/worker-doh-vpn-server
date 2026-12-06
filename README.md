# Worker DoH VPN — Server

Backend VPN **Worker-only eksperimental**, memakai Cloudflare Worker + SQLite Durable Objects. Tanpa Railway/VPS. Berpasangan dengan aplikasi Android Worker DoH VPN; bukan Rail DoH IP-packet lama atau klien VLESS/Trojan.

## Status nyata

- Deployment Worker UI v0.1.1 sudah berhasil dilakukan pada akun pemilik melalui Wrangler.
- Backend memiliki 25 tes otomatis yang lolos; storage, rotasi token, DNS dan TCP diuji di workerd lokal.
- Server publik telah menghasilkan TCP HTTP 204 dan HTTPS HTTP 200 dengan verifikasi sertifikat tujuan, termasuk melalui kode bridge Java APK.
- **Uji HP pengguna: sebagian trafik berhasil, tetapi banyak situs tidak dapat dibuka.** Pemutaran video belum dikonfirmasi. Diagnosis APK saat ini masih terlalu umum untuk membedakan semua penyebab gagal.
- Bukan VPN yang menjamin semua situs/aplikasi bekerja. Jangan menyamakan readiness, DNS sukses atau satu tes HTTPS dengan keberhasilan seluruh trafik HP.

## Batas platform — baca sebelum deploy

- Hanya **TCP IPv4 + DNS**.
- Tidak ada UDP umum, QUIC, ICMP atau forwarding IPv6.
- Tujuan TCP ke IP Cloudflare dibatasi oleh platform. Mengganti DNS tidak menghapus batas tersebut.
- Sesi TCP hidup di memori Durable Object; sesi tidak pulih saat eviction/restart/deploy.
- Polling dan permintaan per koneksi menggunakan kuota/biaya Worker dan Durable Objects.
- Bukan DNSTT, bukan bypass kuota DNS, bukan jaminan anonimitas, belum diaudit.

## Keamanan repository

**Kredensial server asli tidak disertakan.** Modul `src/embedded.js` berisi password admin dan token VPN bawaan untuk deployment milik pengguna; file ini sengaja diabaikan Git. Jangan menghapus ignore, jangan memakai `git add -f`, dan jangan mengunggah file bundle pribadi yang berisi konstanta kredensial.

Password admin berbeda dari token VPN. Jangan memakai password contoh publik sebagai kredensial produksi.

## Setup dari clone baru

Prasyarat: Node.js 22.12+, npm, akun Cloudflare.

```sh
npm ci
npm run setup
npm test
npx wrangler login
npx wrangler deploy
```

`npm run setup` membuat kredensial acak pada `src/embedded.js` lokal, tanpa mencetak nilainya. Baca file itu sendiri untuk password login admin. File yang sudah ada dipertahankan; menjalankan setup lagi tidak merotasi credential.

**Untuk memperbarui deployment yang sudah ada**, pertahankan modul kredensial asli milikmu. Jika bekerja dari clone baru, salin kembali `src/embedded.js` dari backup pribadi sebelum deploy. Jangan membagikan nilainya dalam issue/log/chat. Jika menggunakan build CI, simpan nilai sebagai secrets `WORKER_ADMIN_KEY` dan `WORKER_VPN_TOKEN`, lalu jalankan `npm run setup`. CI tidak akan menghasilkan kredensial acak diam-diam jika secrets belum tersedia.

Konfigurasi `wrangler.jsonc` mempertahankan nama Worker `durable-object-starter`, binding **TCP_SESSIONS**, class **TcpSession**, dan migration SQLite **v1**. Nama repo berbeda dari nama Worker. Periksa account dan nama Worker sebelum deploy agar tidak menimpa deployment yang salah. Jangan mereset riwayat migration pada Worker yang sudah ada.

## UI

Buka URL hasil deployment:

- Login memakai `ADMIN_KEY` lokal, bukan token VPN.
- Lihat/ganti token VPN, pilih DNS upstream, Simpan, dan Uji DNS Server.
- Token/DNS tersimpan di Durable Object; menghapus atau mengganti namespace mengembalikan nilai bawaan kode.
- Password admin hanya berubah jika konstanta kredensial pribadi diganti dan kode dideploy ulang.

## Endpoint

| Path | Fungsi |
|---|---|
| `/` | UI login/pengaturan, tanpa menampilkan kredensial ke pengunjung anonim |
| `/health` | readiness binding/storage; bukan tes konektivitas seluruh VPN |
| `/vpn/dns-query` | protokol stream khusus, POST, Bearer token VPN |
| `/dns-query` | DoH standar GET/POST, tetap wajib Bearer token VPN |

## Tes lokal

```sh
npx wrangler dev --local --ip 0.0.0.0 --port 8791 --inspector-port 9241
```

Pada terminal lain:

```sh
npm test
npm run test:runtime
```

Tes runtime mengubah token/DNS sementara lalu memulihkan konfigurasi dalam `finally`; jalankan hanya pada instance lokal yang tidak sedang digunakan. Interupsi paksa dapat menghalangi pemulihan, jadi periksa kembali UI jika tes terhenti.

Tes runtime memakai tujuan TCP non-Cloudflare; domain yang sekarang berada di rentang Cloudflare tidak cocok untuk smoke test forwarding ini.

## Android / Termux

Node.js Termux native dan Debian proot mempunyai lingkungan paket berbeda. Runtime workerd ARM64 bisa gagal karena asumsi virtual address space TCMalloc pada kernel Android; memasang ulang npm atau menambah heap Node tidak otomatis memperbaikinya. Pada perangkat pengguna, login dan deploy Wrangler berhasil dari Debian proot tetapi `wrangler dev` lokal gagal. Tes lokal harus dilakukan pada lingkungan kompatibel atau dengan build workerd yang divalidasi secara terpisah. Jangan mengunduh binary pihak ketiga tanpa pemeriksaan provenance/integritas.

## Struktur

- `src/index.js`: entry point, mengekspor default Worker dan class TcpSession.
- `src/worker.js`: Durable Object untuk sesi TCP dan penyimpanan konfigurasi.
- `src/admin.js`, `src/ui.js`: autentikasi admin, UI, konfigurasi dan uji DNS.
- `src/wire.js`, `src/router.js`, `src/session.js`: framing dan forwarding.
- `scripts/setup-credentials.mjs`: pembuatan kredensial lokal yang diabaikan Git.
- `scripts/live-readonly.mjs`: probe/TCP/HTTPS publik tanpa mengubah konfigurasi, membutuhkan endpoint dan token milik sendiri; jangan mencetak token ke log.
- `scripts/runtime-test.mjs`: tes integrasi lokal.

Arsitektur satu file pribadi untuk editor dashboard tetap memungkinkan, tetapi bundle yang menanam kredensial **tidak boleh dimasukkan ke repo publik**. Deploy Wrangler dari project ini menyiapkan binding/migration secara otomatis pada deployment pertama yang valid.
