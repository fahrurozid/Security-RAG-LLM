# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: Suspicious Windows Service Creation
- Kategori Insiden: Persistence
- Tanggal & Waktu: 2026-11-17T09:14:58.920979300Z
- Log Source: Security EventChannel
- Source IP: Tidak tersedia di event
- Destination IP: 192.168.51.146
- Destination Port: Tidak tersedia dalam log
- Host / Agent: winsvrad-soclab (192.168.51.146)
- Severity: Medium
- Wazuh Rule ID: 100249
- Status Mitigasi: Tidak diberikan
- MITRE Framework:
  - T1059.003: Windows Command Shell
  - T1543.003: Windows Service

## Analisis Insiden

Aktivitas yang terdeteksi adalah penciptaan layanan baru di sistem Windows menggunakan `cmd.exe` dan `sc.exe`. Perintah `echo sc.exe create TestService binPath= C:\\Windows\\System32\\notepad.exe` menunjukkan bahwa layanan baru bernama "TestService" akan dibuat dengan eksekutable Notepad. 

Berdasarkan MITRE ATT&CK, aktivitas ini sesuai dengan teknik T1059.003 (Windows Command Shell) dan T1543.003 (Windows Service). Teknik T1059.003 menggambarkan penggunaan `cmd.exe` untuk menjalankan perintah, sementara T1543.003 mencakup penciptaan layanan baru yang dapat digunakan untuk persistensi.

## Analisis Dampak

- Aktual: Potensi peningkatan persistensi pada sistem.
- Potensial: Jika layanan ini berhasil dibuat, serangan dapat terus berlanjut bahkan setelah sistem reboot.

Investigasi lanjutan diperlukan untuk memverifikasi apakah layanan "TestService" telah benar-benar dibuat dan dijalankan.

## Rekomendasi

1. **Investigasi Lanjutan**: Verifikasi apakah layanan "TestService" telah berhasil dibuat dan dijalankan.
2. **Pemantauan Jaringan**: Monitor jaringan untuk aktivitas yang mencurigakan dari IP 192.168.51.146.
3. **Pembatasan Akses**: Periksa dan batasi akses ke `cmd.exe` dan `sc.exe` jika tidak diperlukan.

## Catatan
- Tidak ada bukti yang menunjukkan bahwa layanan "TestService" telah benar-benar dibuat atau dijalankan.
- Dampak potensial masih perlu diverifikasi.
