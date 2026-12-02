# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: Aktivitas Arsitektur File yang Mencurigakan
- Kategori Insiden: Deteksi Arsip File
- Tanggal & Waktu: 2026-11-17T09:18:12.199Z
- Log Source: Windows Security Event Channel
- Source IP: Tidak tersedia di event
- Destination IP: 192.168.51.146
- Destination Port: Tidak tersedia
- Host / Agent: winsvrad-soclab (Agent ID: 003)
- Severity: CRITICAL (Level 15)
- Wazuh Rule ID: 100254
- Status Mitigasi: Informasi tidak tersedia
- MITRE Framework:
  - ATT&CK: T1059.003, T1685.005

## Analisis Insiden

Aktivitas yang terdeteksi adalah penggunaan perintah `cmd.exe` untuk menjalankan komando `7z.exe a C:\Users\Public\Documents\archive.7z C:\Users\Public\Documents\*.txt`, yang menunjukkan upaya arsipasi file melalui utilitas 7-Zip. Perintah ini dieksekusi oleh pengguna Administrator melalui PowerShell, dan terdeteksi sebagai aktivitas mencurigakan.

Referensi ATT&CK T1059.003 (Windows Command Shell) relevan dengan penggunaan `cmd.exe` untuk menjalankan perintah arsipasi file. Namun, tidak ada bukti yang menunjukkan bahwa ini adalah bagian dari serangan atau aktivitas jahat lainnya.

## Analisis Dampak

- Aktivitas mencurigakan dapat mengindikasikan upaya penyusunan data sebelum eksploitasi atau exfiltration.
- Potensi dampak termasuk peningkatan risiko data bocor jika file yang diarsipkan berisi informasi sensitif.

## Rekomendasi

1. **Investigasi Lanjutan**: Verifikasi apakah aktivitas arsipasi ini dilakukan oleh pengguna Administrator secara sah atau mencurigakan.
2. **Pemantauan File**: Pantau file yang diarsipkan dan pastikan tidak ada data sensitif yang terlibat.
3. **Log Monitoring**: Periksa log sistem untuk melihat apakah ada aktivitas lain yang mencurigakan sebelum dan sesudah deteksi ini.

---

Laporan ini berfokus pada bukti yang diberikan dalam raw alert dan tidak membuat asumsi lebih lanjut tanpa bukti tambahan.
