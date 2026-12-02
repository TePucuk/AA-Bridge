# Raize T-Link: catatan progres

Tujuan: Android Auto di Toyota Raize 2025 G Turbo. Head unit pabrikan hanya mendukung
JVCKenwood **T-Link**, tanpa Android Auto. Rencananya, AA Bridge menyamar sebagai T-Link
lalu mengirim layar Android Auto ke head unit.

Dikerjakan dari 2 PC/laptop. **File ini adalah sumber konteks bersama.** Perbarui file ini
dan push setiap kali ada progres.

## Cara kerja

- salah satu Laptop tidak punya JDK atau Android SDK. APK di-build oleh GitHub Actions di fork
  https://github.com/TePucuk/AA-Bridge, yang hanya berjalan saat ada push ke `main` atau PR.
  Artifact hasilnya bernama `app-debug`.
- Branch kerja `raize-tlink-sniffer` di-fast-forward ke `fork/main` supaya CI jalan.
  Remote `fork` adalah fork pribadi, sedangkan `origin` adalah upstream alimorgaan.
- Identitas git di repo ini: `TePucuk <TePucuk@users.noreply.github.com>`. Jangan pakai
  email kantor.
- **Jangan commit** APK T-Link, bugreport, atau ZIP log AA Bridge. Semuanya berisi data
  pribadi atau milik pihak ketiga. Taruh saja di root repo tanpa di-track.
- Tes di mobil:
  1. Pasang APK.
  2. Colok kabel, lalu pilih AA Bridge → Sekali saja.
  3. Tunggu sekitar 30 detik, lalu cabut kabel.
  4. Bagikan log dari Home dan taruh ZIP-nya di root repo.

## Yang sudah diketahui

- T-Link adalah build JVCKenwood dari RealVNC **VNC Automotive**. HP berperan sebagai VNC
  server, sedangkan head unit menjalankan "VNC Automotive Native Viewer SDK".
- USB AOA accessory: `manufacturer=com.jvckenwood`, `model=tlink`, `version=1.0`.
- Viewer menerima encoding H.264 (`1211250228` = 'H264'). Framebuffer diskalakan menjadi
  sekitar 1024x472.
- Lisensi (OLC) ada di sisi HP dan tidak dipaksakan. HP mengirim "context information"
  berisi aplikasi foreground, jadi head unit mungkin mem-blank aplikasi yang tidak ada di
  whitelist-nya.
- **AAP bearer** (hasil decompile `defpackage.s60` dari T-Link 1.3.12), tanpa kriptografi:
  - HP mengirim hello V2 44 byte `FF FF 00 00 0A 0A 'v02' 00 00 00` + UUID HP (16) +
    nol (16), lalu `FF FF 00 00 0A 0A 'DEV'`.
  - Host menjawab dengan salah satu dari dua bentuk:
    - `...'HOST'` (V1): sesudahnya stream polos.
    - 44 byte `v02` + id host + id HP (V2).
  - Selama id HP belum di-echo, T-Link mengulang hello + DEV setiap 1 detik.
  - Dalam V2, setiap transfer diawali header 44 byte (HP→host: `v02` + HP + host). HP
    mengirim keepalive berupa header saja setiap 1 detik, dan link putus kalau 5 detik
    tidak ada RX.
  - Panjang transfer maksimal 15871 byte. Hindari panjang kelipatan 512.
- Setelah bearer tersambung, keduanya bicara RFB (VNC) biasa: version → security →
  ClientInit.

## Riwayat

| Tanggal | Commit | Hasil |
|---|---|---|
| 2026-12-01 | 4e3a529 | Sniffer untuk com.jvckenwood/tlink. Hasil di mobil: head unit diam (0 byte). |
| 2026-12-02 | 3385ab3 | Probe `RFB 003.008` polos. Tetap tidak ada jawaban. |
| 2026-12-02 | a008c6e | `TLinkProbe`: hello AAP bearer → RFB. Juga memperbaiki double-start sniffer. |
| 2026-12-02 | 01ee96d | Hasil tes a008c6e: head unit menjawab dalam 12 ms dengan frame `v02` [id host][16×00], diulang tiap detik selama sekitar 27 detik. Probe menganggapnya mismatch. Sekarang probe mengulang hello tiap detik. Setelah 4 kali percobaan, probe berselang-seling dengan hello yang meng-echo id host, dan menyerah setelah 30 kali. CI hijau: run 46789319784. |

## Langkah berikutnya

- [ ] Tes APK 01ee96d di mobil, lalu cari baris log berikut:
  - `host answered v02 ... after N resends`: bearer berhasil tersambung.
  - `viewer RFB version` / `viewer chose security type`: tipe 1 berarti tanpa kriptografi
    VNC.
  - `never echoed our id`: hello versi mana pun tidak diterima. Kalau ini yang muncul,
    bandingkan dengan urutan byte T-Link asli.
- [ ] Kalau security None diterima, kirim ServerInit dan satu frame H.264 statis untuk
  menguji tampilan.
- [ ] Sambungkan stream H.264 dari `AaSessionProbe` (Android Auto) ke encoding H264 milik
  VNC.

Risiko yang masih terbuka: pemeriksaan security atau signature di VNC Automotive,
whitelist aplikasi di head unit, dan EIO pada link AOA.
