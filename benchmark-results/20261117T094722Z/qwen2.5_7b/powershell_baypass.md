# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: PowerShell Execution Policy Bypass
- Kategori Insiden: Potensi Serangan
- Tanggal & Waktu: 2026-11-17T09:18:27.921059200Z
- Log Source: Security Event Channel
- Source IP: Tidak tersedia di event
- Destination IP: 192.168.51.146
- Destination Port: Tidak tersedia dalam log
- Host / Agent: winsvrad-soclab (IP: 192.168.51.146)
- Severity: Medium
- Wazuh Rule ID: 100256
- Status Mitigasi: Belum diterapkan
- MITRE Framework: T1059.001 (PowerShell), T1202 (Indirect Command Execution)

## Analisis Insiden

Aktivitas yang terdeteksi melibatkan eksekusi PowerShell dengan kebijakan eksekusi yang diabaikan. Event ini mencatat bahwa proses baru `cmd.exe` telah dibuat oleh `powershell.exe`, dan command line-nya menunjukkan `-ExecutionPolicy Bypass -Command Write-Output Mweheheh`. Berdasarkan MITRE ATT&CK, kandidat relevan adalah T1059.001 (PowerShell) dan T1202 (Indirect Command Execution), yang mencakup eksekusi skrip PowerShell dengan kebijakan eksekusi yang diabaikan.

## Analisis Dampak

- Aktual: Tidak ada bukti kompromisi sistem, kehilangan data, atau gangguan layanan.
- Potensi: Jika serangan berhasil, dapat memungkinkan penyerang untuk menjalankan skrip dengan hak administrator tanpa restruktur eksekusi.

## Rekomendasi

1. **Investigasi Lanjutan**: Verifikasi apakah ada aktivitas mencurigakan lainnya yang terkait dengan PowerShell di host ini.
2. **Pemantauan Jaringan**: Monitor koneksi keluar masuk ke IP 192.168.51.146 untuk deteksi potensi komunikasi jarak jauh.
3. **Pengujian Kebijakan Eksekusi PowerShell**: Uji kebijakan eksekusi PowerShell di seluruh lingkungan untuk memastikan konfigurasi yang aman.

## Catatan

Tidak ada bukti yang cukup untuk menyimpulkan bahwa sistem telah dikompromikan. Investigasi lanjutan diperlukan untuk menentukan apakah aktivitas ini merupakan bagian dari serangan atau hanya kebijakan pengguna yang tidak sesuai.
