# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: Deteksi Penggunaan Cmd.exe untuk Enumerasi Privilege dan User
- Kategori Insiden: Enumerasi Privilege dan User
- Tanggal & Waktu: 2026-11-17T09:18:04.833565900Z
- Log Source: Windows Security Event Channel
- Source IP: Tidak tersedia di event
- Destination IP: 192.168.51.146
- Destination Port: Tidak tersedia di event
- Host / Agent: winsvrad-soclab (Agent ID: 003)
- Severity: CRITICAL
- Wazuh Rule ID: 100253
- Status Mitigasi: Informasi tidak tersedia
- MITRE Framework:
  - ATT&CK: T1059.003 (Windows Command Shell)

## Analisis Insiden

Deteksi terjadi pada tanggal 2026-11-17 pukul 09:18:04 UTC, ketika sebuah proses baru dibuat di sistem dengan nama `cmd.exe`. Proses ini dimulai dari PowerShell dan menggunakan perintah `echo whoami.exe /all` untuk mencoba mendapatkan informasi detail tentang hak akses pengguna. Aktivitas ini terdeteksi oleh Wazuh Rule ID 100253 sebagai "CRITICAL: Detailed user and privilege enumeration detected."

Perilaku yang dijelaskan dalam kandidat ATT&CK T1059.003 (Windows Command Shell) memiliki kemiripan dengan aktivitas terdeteksi, tetapi bukti penting seperti hasil output dari perintah `whoami.exe /all` tidak tersedia dalam log sehingga sulit untuk memastikan bahwa teknik tersebut berhasil dilakukan.

## Analisis Dampak

- Aktual: Tidak ada bukti yang menunjukkan dampak langsung pada sistem.
- Potensial: Jika perintah `whoami.exe /all` berhasil dieksekusi, informasi detail tentang hak akses pengguna dapat digunakan untuk penelusuran lebih lanjut atau serangan lateral.

## Rekomendasi

1. **Investigasi Lanjutan**: Periksa log sistem dan aplikasi lainnya untuk melihat apakah perintah `whoami.exe /all` berhasil dieksekusi dan menghasilkan informasi yang dapat digunakan oleh pelaku.
2. **Pemantauan Aktif**: Monitor aktivitas pengguna Administrator di host tersebut selama beberapa hari ke depan untuk mendeteksi tanda-tanda perilaku mencurigakan atau peningkatan risiko serangan.
3. **Verifikasi Privilege**: Pastikan bahwa hak akses dan privilege pengguna Administrator telah diperiksa dan dikonfirmasi sesuai dengan standar keamanan yang berlaku.

---

Laporan ini didasarkan pada bukti yang tersedia dalam raw alert dan tidak mencakup asumsi atau kesimpulan yang tidak didukung oleh data.
