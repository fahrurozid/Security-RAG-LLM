# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: Potensi Eksekusi Malware dengan Akses Jarak Jauh
- Kategori Insiden: Potensi Serangan Malware
- Tanggal & Waktu: 2026-11-12T03:47:17.516466800Z
- Log Source: Security Event Channel
- Source IP: Tidak tersedia di event
- Destination IP: 192.168.51.146
- Destination Port: Tidak tersedia dalam log
- Host / Agent: winsvrad-soclab (IP: 192.168.51.146)
- Severity: CRITICAL
- Wazuh Rule ID: 100242
- Status Mitigasi: Tidak diberikan dalam log
- MITRE Framework:
  - T1218.002 (Control Panel)
  - T1059.003 (Windows Command Shell)
  - T1219 (Remote Access Tools)

## Analisis Insiden

Aktivitas yang terdeteksi melibatkan eksekusi proses baru di sistem `winsvrad-soclab` dengan perintah `cmd.exe /c "echo rundll32.exe suspicious.dll,PlugXPayload"`. Perintah ini mencurigakan karena mengindikasikan potensi eksekusi DLL yang tidak dikenal (`suspicious.dll`) melalui `rundll32.exe`, yang merupakan metode umum untuk menjalankan kode berbahaya di Windows.

Berdasarkan MITRE ATT&CK, aktivitas ini sesuai dengan teknik:
- **T1218.002 (Control Panel)**: Penggunaan `control.exe` atau `cpl` file yang dapat dibuat menjadi eksekusi DLL.
- **T1059.003 (Windows Command Shell)**: Penggunaan `cmd.exe` untuk menjalankan perintah shell, yang bisa digunakan untuk eksekusi kode berbahaya.

## Analisis Dampak

### Aktual
- Tidak ada bukti kompromisi sistem atau kehilangan data.
- Potensi dampak: Eksekusi kode berbahaya dapat mengakibatkan kontrol jarak jauh, pencurian informasi, atau kerusakan pada sistem.

### Potensial
- Jika `suspicious.dll` benar-benar berbahaya, dapat menyebabkan kompromisi total sistem.
- Risiko tinggi terhadap integritas dan keamanan data.

## Rekomendasi

1. **Investigasi Lanjutan**: Kumpulkan bukti tambahan untuk memverifikasi apakah `suspicious.dll` berbahaya.
2. **Pemantauan Jaringan**: Monitor koneksi jaringan yang tidak biasa dari sistem ini.
3. **Verifikasi Proses**: Verifikasi proses yang mencurigakan dan lakukan analisis forensik pada log.

## Catatan
- Geolokasi dan data reputasi penyerang belum tersedia, sehingga sulit untuk menentukan asal-usul serangan.
- Tidak ada aset GLPI yang cocok dengan hostname atau IP target.
