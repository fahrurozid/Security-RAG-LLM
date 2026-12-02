# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: User and Privilege Enumeration Detected
- Kategori Insiden: Unauthorized Access
- Tanggal & Waktu: 2026-11-17T09:18:04.833565900Z
- Log Source: Security Event Channel
- Source IP: Tidak tersedia di event
- Destination IP: 192.168.51.146
- Destination Port: Tidak tersedia dalam log
- Host / Agent: winsvrad-soclab (IP: 192.168.51.146)
- Severity: Medium
- Wazuh Rule ID: 100253
- Status Mitigasi: Tidak diterapkan
- MITRE Framework:
  - T1059.003: Windows Command Shell

## Analisis Insiden

Aktivitas yang terdeteksi melibatkan ekstrusi detail pengguna dan hak akses, dengan perintah `cmd.exe` dijalankan oleh akun Administrator untuk mengeksekusi `echo whoami.exe /all`. Perintah ini mencurigakan karena dapat digunakan untuk mengumpulkan informasi tentang identitas pengguna dan hak akses yang berpotensi sensitif. Berdasarkan MITRE ATT&CK, aktivitas ini sesuai dengan teknik T1059.003: Windows Command Shell.

## Analisis Dampak

- Aktual: Tidak ada bukti kompromisi sistem atau kehilangan data.
- Potensial: Risiko kerugian privasi pengguna dan potensi akses yang tidak sah ke informasi sensitif.

## Rekomendasi

1. **Investigasi Lanjutan**: Kumpulkan lebih banyak bukti tentang aktivitas ekstrusi detail pengguna dan hak akses.
2. **Verifikasi Aktivitas Mencurigakan**: Verifikasi apakah perintah `cmd.exe` tersebut benar-benar dijalankan oleh akun Administrator dan apa yang diperoleh dari perintah tersebut.
3. **Pemantauan Lanjutan**: Terus pantau aktivitas pada host `winsvrad-soclab` untuk deteksi dini potensi serangan lanjut.

## Notes

- Tidak ada bukti kompromisi sistem atau kehilangan data yang dapat diverifikasi.
- MITRE ATT&CK dan D3FEND tidak memiliki referensi yang relevan berdasarkan bukti alert.
