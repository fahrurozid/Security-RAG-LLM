# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: Firewall Configuration Change Alert
- Kategori Insiden: Defense Evasion
- Tanggal & Waktu: 2026-11-17T09:17:50.997758000Z
- Log Source: Security Event Channel
- Source IP: Tidak tersedia di event
- Destination IP: 192.168.51.146
- Destination Port: Tidak tersedia dalam log
- Host / Agent: winsvrad-soclab (IP: 192.168.51.146)
- Severity: Medium
- Wazuh Rule ID: 100251
- Status Mitigasi: Belum diterapkan
- MITRE Framework: T1686.003 (Windows Host Firewall)

## Analisis Insiden

Aktivitas yang terdeteksi adalah perubahan konfigurasi firewall Windows, di mana firewall protection telah dinonaktifkan melalui proses baru yang dibuat oleh administrator. Perintah `netsh.exe advfirewall set allprofiles state off` menunjukkan bahwa firewall pada semua profil (domain, private, public) telah dinonaktifkan.

Berdasarkan MITRE ATT&CK, aktivitas ini sesuai dengan teknik T1686.003 yang menggambarkan modifikasi atau penonaktifan Windows host firewall untuk mengelola akses jaringan. Perubahan konfigurasi firewall dapat memungkinkan akses ke layanan jarak jauh dan membuka port untuk komunikasi kontrol dan perintah.

## Analisis Dampak

- Aktual: Tidak ada bukti yang menunjukkan bahwa sistem telah dikompromikan atau data hilang.
- Potensi: Jika firewall dinonaktifkan, sistem mungkin rentan terhadap serangan jaringan dan akses tidak sah.

## Rekomendasi

1. **Investigasi Lanjutan**: Verifikasi apakah perubahan konfigurasi firewall ini dilakukan secara sah oleh administrator atau disebabkan oleh aktivitas mencurigakan.
2. **Pemantauan Jaringan**: Melakukan pemantauan lanjut pada jaringan untuk mendeteksi aktivitas anomali yang mungkin terjadi.
3. **Mitigasi**: Rekonfigurasi firewall ke posisi default atau mengaktifkan kembali jika perubahan ini tidak sah.

## Catatan
- Tidak ada bukti yang menunjukkan bahwa sistem telah dikompromikan, tetapi perubahan konfigurasi firewall dapat meningkatkan risiko.
