# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: Perubahan Konfigurasi Firewall Windows
- Kategori Insiden: Kompromisi Potensial
- Tanggal & Waktu: 2026-11-17 09:17:50
- Log Source: Windows EventChannel (Event ID 4688)
- Source IP: Informasi tidak tersedia
- Destination IP: 192.168.51.146
- Destination Port: Informasi tidak tersedia
- Host / Agent: winsvrad-soclab (IP: 192.168.51.146)
- Severity: Medium (Skor: 52.44)
- Wazuh Rule ID: 100251
- Status Mitigasi: Tidak dilakukan
- MITRE Framework: T1686.003 - Windows Host Firewall

## Analisis Insiden

Ditemukan aktivitas yang mencurigakan berupa perubahan konfigurasi firewall Windows untuk menonaktifkan perlindungan. Pada tanggal 2026-11-17 pukul 09:17:50, proses `cmd.exe` dijalankan oleh pengguna Administrator melalui `powershell.exe` dengan perintah `echo netsh.exe advfirewall set allprofiles state off`. Perintah ini bertujuan untuk menonaktifkan firewall pada semua profil (public, private, domain), yang dapat memungkinkan akses tidak sah ke sistem atau kebocoran data. Berdasarkan referensi ATT&CK T1686.003, aktivitas ini sesuai dengan pola yang sering digunakan oleh pelaku ancaman untuk menghindari deteksi dan memungkinkan komunikasi dengan server C2 atau eksploitasi lebih lanjut.

## Analisis Dampak

- **Dampak aktual:** Tidak ada bukti langsung bahwa firewall berhasil dinonaktifkan atau bahwa sistem telah dikompromikan.
- **Dampak potensial:** Jika konfigurasi firewall berhasil diubah, dapat terjadi kebocoran data, akses tidak sah, atau eksploitasi lebih lanjut oleh pelaku ancaman.

## Rekomendasi

1. **Verifikasi konfigurasi firewall:** Periksa status firewall melalui `netsh advfirewall show allprofiles` untuk memastikan apakah firewall benar-benar dinonaktifkan.
2. **Investigasi proses dan pengguna Administrator:** Lakukan audit logon dan aktivitas pengguna Administrator untuk memastikan tidak ada aktivitas mencurigakan lainnya.
3. **Pemantauan dan log audit:** Pastikan log keamanan dan event log tidak dimodifikasi atau dihapus, serta aktifkan pemantauan terhadap perubahan konfigurasi firewall.
