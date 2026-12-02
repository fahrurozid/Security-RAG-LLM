# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: File Archiving Activity Detected
- Kategori Insiden: Suspicious Activity
- Tanggal & Waktu: 17 November 2026, 09:18:12 WIB
- Log Source: Security Event Channel
- Source IP: Tidak tersedia di event
- Destination IP: 192.168.51.146
- Destination Port: Tidak tersedia dalam log
- Host / Agent: winsvrad-soclab (IP: 192.168.51.146)
- Severity: Medium
- Wazuh Rule ID: 100254
- Status Mitigasi: Belum diterapkan
- MITRE Framework: T1059.003 (Windows Command Shell), AN1458

## Analisis Insiden

Aktivitas yang terdeteksi melibatkan eksekusi perintah `cmd.exe` untuk mengarsip file menggunakan utility 7z.exe. Perintah tersebut dieksekusi oleh PowerShell, yang menunjukkan bahwa ada aktivitas mencurigakan di sistem.

Berdasarkan MITRE ATT&CK:
- **T1059.003 (Windows Command Shell)**: Adversaries may abuse the Windows command shell for execution.
  - Perintah `cmd.exe` dieksekusi dengan parameter yang menunjukkan aktivitas arsip file, yang sesuai dengan perilaku ini.

Berdasarkan D3FEND:
- **AN1458**: Detects adversarial archiving of files prior to exfiltration by correlating execution of compression/encryption utilities with subsequent creation of large compressed or encrypted files.
  - Aktivitas eksekusi utility 7z.exe dan perintah arsip file mencocokkan dengan analisis ini.

## Analisis Dampak

- **Aktual**: Tidak ada bukti kompromisi sistem, kehilangan data, atau gangguan layanan yang terkonfirmasi.
- **Potensi**: Risiko potensial untuk data sensitif dalam direktori `C:\Users\Public\Documents` dapat diperlakukan jika serangan berhasil.

## Rekomendasi

1. **Investigasi dan Pengumpulan Bukti**:
   - Investigasikan aktivitas yang terdeteksi lebih lanjut, termasuk melihat log event lain yang mungkin berhubungan.
   - Periksa file `archive.7z` yang dibuat untuk memastikan tidak ada data sensitif yang dicuri.

2. **Verifikasi Aktivitas Mencurigakan**:
   - Verifikasi apakah perintah `cmd.exe` dan 7z.exe dieksekusi oleh user yang sah atau oleh entitas mencurigakan.
   - Periksa history PowerShell untuk melihat aktivitas sebelumnya.

3. **Pembatasan atau Isolasi**:
   - Jika ditemukan indikasi serangan, isolasikan host `winsvrad-soclab` dari jaringan untuk mencegah penyebaran.
   - Terapkan monitoring tambahan pada host tersebut untuk deteksi awal aktivitas mencurigakan.

## Catatan
Investigasi lanjutan diperlukan untuk memastikan tidak ada kompromisi sistem yang terjadi.
