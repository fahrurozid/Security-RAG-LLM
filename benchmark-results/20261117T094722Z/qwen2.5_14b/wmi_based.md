# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: Deteksi Pembuatan Proses Melalui WMI
- Kategori Insiden: Eksekusi
- Tanggal & Waktu: 2026-11-17T09:18:20.513426500Z
- Log Source: Security Event Channel
- Source IP: Informasi tidak tersedia
- Destination IP: 192.168.51.146
- Destination Port: Informasi tidak tersedia
- Host / Agent: winsvrad-soclab (Agent ID: 003)
- Severity: CRITICAL
- Wazuh Rule ID: 100255
- Status Mitigasi: Informasi tidak tersedia
- MITRE Framework:
  - ATT&CK: T1047, T1059.003

## Analisis Insiden

Deteksi raw alert menunjukkan bahwa sebuah proses baru telah dibuat melalui Windows Management Instrumentation (WMI). Aktivitas ini terjadi ketika pengguna Administrator menjalankan perintah PowerShell yang menghasilkan eksekusi `cmd.exe` dengan argumen `/c "echo wmic.exe /node:192.168.51.150 process call create notepad.exe"`. Ini menunjukkan bahwa ada upaya untuk menggunakan WMI untuk menjalankan perintah di jaringan.

Berdasarkan konteks ATT&CK, perilaku ini konsisten dengan teknik T1047 (Windows Management Instrumentation) dan T1059.003 (Windows Command Shell), yang melibatkan penggunaan WMI untuk menjalankan perintah atau eksekusi melalui shell Windows.

## Analisis Dampak

- Aktivitas mencurigakan ini dapat menunjukkan upaya untuk melakukan akses jarak jauh ke sistem lain dalam jaringan, yang berpotensi mengarah pada penyebaran malware atau pelaksanaan serangan lanjutan.
- Potensi dampak termasuk eksploitasi sistem lain di jaringan dan potensi pencurian data atau instalasi backdoor.

## Rekomendasi

1. **Investigasi Lanjutan**: Lakukan investigasi lebih lanjut untuk memvalidasi apakah ada aktivitas mencurigakan lainnya yang terkait dengan IP 192.168.51.146 dan pengguna Administrator.
2. **Pembatasan Akses**: Jika diperlukan, batasi akses ke sistem yang terlibat untuk mencegah penyebaran lebih lanjut.
3. **Memonitor Aktivitas WMI**: Memonitor aktivitas WMI secara mendalam untuk mengidentifikasi dan memblokir perilaku mencurigakan lainnya.

---

Laporan ini berfokus pada bukti yang ada dalam raw alert dan relevansi dengan retrieved knowledge, tanpa membuat asumsi atau kesimpulan yang tidak didukung oleh data.
