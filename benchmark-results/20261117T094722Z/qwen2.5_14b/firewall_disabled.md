# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: Pengubah Konfigurasi Windows Firewall
- Kategori Insiden: Defense Evasion
- Tanggal & Waktu: 2026-11-17T09:17:50.997Z
- Log Source: Security EventLog
- Source IP: Informasi tidak tersedia
- Destination IP: 192.168.51.146
- Destination Port: Informasi tidak tersedia
- Host / Agent: winsvrad-soclab (Agent ID: 003)
- Severity: CRITICAL
- Wazuh Rule ID: 100251
- Status Mitigasi: Informasi tidak tersedia
- MITRE Framework:
  - ATT&CK: T1686.003

## Analisis Insiden

Raw alert menunjukkan bahwa konfigurasi Windows Firewall pada host `winsvrad-soclab` (IP: 192.168.51.146) telah berubah untuk mematikan perlindungan di satu atau lebih profil jaringan. Aktivitas ini terdeteksi melalui event ID 4688 yang mencatat pembuatan proses baru, dimana perintah `echo netsh.exe advfirewall set allprofiles state off` dieksekusi dari PowerShell.

Berdasarkan retrieved knowledge, perilaku ini sesuai dengan teknik ATT&CK T1686.003 (Windows Host Firewall), yang melibatkan modifikasi atau penghapusan Windows host firewall untuk menghindari kontrol jaringan. Namun, raw alert hanya menunjukkan indikasi perintah dan bukan pelaksanaannya.

## Analisis Dampak

1. Aktivitas mencurigakan ini dapat memungkinkan akses tidak sah ke layanan remote atau membuka port untuk lalu lintas komando dan kontrol.
2. Potensi dampak termasuk peningkatan risiko penetrasi jaringan dan eksfiltrasi data.

## Rekomendasi

1. Verifikasi apakah perintah `netsh.exe advfirewall set allprofiles state off` telah berhasil dieksekusi dengan memeriksa status firewall saat ini.
2. Lakukan investigasi lebih lanjut untuk menentukan apakah ada aktivitas mencurigakan lainnya yang terjadi sebelum atau sesudah perubahan konfigurasi firewall.
3. Aktifkan logging dan monitoring tambahan pada event security untuk mendeteksi modifikasi jaringan atau firewall di masa depan.
