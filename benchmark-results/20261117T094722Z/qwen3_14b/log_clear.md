# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: Deteksi Aktivitas Pembersihan Log Windows
- Kategori Insiden: Deteksi Aktivitas Suspicious
- Tanggal & Waktu: 2026-11-17 09:17:03
- Log Source: Windows Event Log (Security)
- Source IP: Informasi tidak tersedia
- Destination IP: 192.168.51.146
- Destination Port: Informasi tidak tersedia
- Host / Agent: winsvrad-soclab (IP: 192.168.51.146)
- Severity: Medium
- Wazuh Rule ID: 100250
- Status Mitigasi: Informasi tidak tersedia
- MITRE Framework: T1685.005 - Clear Windows Event Logs

## Analisis Insiden

Aktivitas yang terdeteksi adalah eksekusi perintah `wevtutil.exe cl Security` melalui proses `cmd.exe`, yang diinisiasi oleh pengguna Administrator. Perintah ini bertujuan untuk membersihkan log keamanan (Security Event Log) di sistem Windows. Berdasarkan referensi ATT&CK T1685.005, aktivitas ini sering digunakan oleh pelaku jahat untuk menghilangkan jejak aktivitas intrusi. Meskipun perintah ini belum menunjukkan keberhasilan pembersihan log secara langsung, kemungkinan besar aktivitas ini dilakukan untuk menghindari deteksi oleh sistem keamanan. Tidak ada indikasi aktivitas yang jelas terkait dengan D3FEND dalam konteks ini.

## Analisis Dampak

- **Aktual:** Tidak ada bukti bahwa log event telah berhasil dibersihkan atau aktivitas intrusi telah terjadi.
- **Potensi:** Jika aktivitas ini dilakukan sebagai bagian dari serangan, maka dapat menghambat investigasi keamanan dan memungkinkan pelaku jahat untuk menghindari deteksi lebih lanjut.

## Rekomendasi

1. Lakukan investigasi lebih lanjut untuk memverifikasi apakah log event telah benar-benar dibersihkan dan apakah ada aktivitas lain yang terkait.
2. Periksa log sistem dan registry untuk mencari indikasi perubahan konfigurasi terkait dengan EventLog atau audit policy.
3. Pertimbangkan untuk memantau aktivitas pengguna Administrator dan memastikan bahwa akses administrator hanya diberikan kepada pihak yang sah.
