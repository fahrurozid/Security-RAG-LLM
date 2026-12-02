# Incident Report (IR)

## Informasi Insiden
- Nama Insiden: Deteksi Pembuatan Proses Baru oleh Administrator untuk Enumerasi Hak Akses
- Kategori Insiden: Discovery / Identity Enumeration
- Tanggal & Waktu: 2026-11-17T09:18:04.833565900Z
- Log Source: Windows Security Event Channel (Event ID 4688)
- Source IP: Tidak tersedia di event
- Destination IP: N/A (Aktivitas lokal pada host target)
- Destination Port: N/A
- Host / Agent: winsvrad-soclab (192.168.51.146)
- Severity: Medium (Skor Risiko 52.44 berdasarkan Wazuh)
- Wazuh Rule ID: 100253
- Status Mitigasi: Belum dilakukan mitigasi otomatis oleh sistem
- MITRE Framework: T1059.003

## Analisis Insiden
Alert ini mendeteksi kejadian pembuatan proses baru pada host `winsvrad-soclab` yang dipicu oleh akun lokal `Administrator`. Bukti dari log Windows Event ID 4688 menunjukkan bahwa proses induk (`powershell.exe`) menjalankan perintah untuk membuat instance `cmd.exe` dengan argumen `/c "echo whoami.exe /all"`. Aktivitas ini secara spesifik bertujuan untuk menampilkan informasi identitas pengguna dan hak akses grup saat ini. Berdasarkan retrieved knowledge, perilaku penggunaan shell command line (CMD) untuk mengeksekusi perintah sistem dikategorikan sebagai teknik **T1059.003 (Windows Command Shell)** dalam kerangka MITRE ATT&CK yang sering digunakan oleh penyerang untuk eksplorasi awal atau enumerasi identitas. Meskipun aktivitas ini dilakukan dengan hak akses Administrator lokal dan bukan bukti langsung bahwa akun tersebut telah diretas secara eksternal, pola penggunaan perintah `whoami.exe /all` melalui CMD dari PowerShell merupakan indikator umum dari fase Discovery (Identitas) dalam serangan siber. Tidak ada indikasi pembersihan log atau instalasi layanan persisten pada event ini yang mendukung teknik lain seperti T1685.005 atau AN1527.

## Analisis Dampak
- **Dampak Aktual:** Belum terjadi kompromi sistem, kebocoran data sensitif, atau gangguan operasional berdasarkan bukti saat ini. Aktivitas terbatas pada pengambilan informasi identitas lokal.
- **Potensi Dampak:** Jika akun Administrator yang digunakan memiliki kredensial yang lemah atau telah dikompromikan sebelumnya (misalnya melalui phishing), aktivitas enumerasi ini dapat menjadi langkah awal untuk memetakan hak akses sistem dan merencanakan serangan lateral lebih lanjut.

## Rekomendasi
1. Verifikasi integritas sesi PowerShell dan pastikan perintah tersebut dijalankan oleh operator internal yang berwenang, bukan akun Administrator yang tidak terduga atau kompromi.
2. Lakukan investigasi lanjutan terhadap proses induk (`powershell.exe`) untuk memastikan tidak ada payload tambahan yang dieksekusi sebelum memanggil CMD.
3. Pertimbangkan penerapan prinsip least privilege dengan membatasi hak akses administratif pada pengguna harian dan memantau penggunaan perintah `whoami` serta enumerasi grup secara ketat menggunakan alat deteksi perilaku (EDR).
