# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: Deteksi Bypass PowerShell Execution Policy
- Kategori Insiden: Eksekusi Script dengan Bypass Policy
- Tanggal & Waktu: 2026-11-17T09:18:27.921Z
- Log Source: Windows Security Event Channel
- Source IP: Tidak tersedia di event
- Destination IP: 192.168.51.146
- Destination Port: Tidak tersedia
- Host / Agent: winsvrad-soclab (Agent ID: 003)
- Severity: CRITICAL
- Wazuh Rule ID: 100256
- Status Mitigasi: Informasi tidak tersedia
- MITRE Framework:
  - ATT&CK: T1059.001, T1059.003, T1202

## Analisis Insiden

Deteksi menunjukkan bahwa sebuah perintah mencoba menjalankan skrip dengan mengabaikan kebijakan eksekusi PowerShell pada sistem target. Aktivitas ini terdeteksi melalui event Windows Security (event ID 4688) yang mencatat pembuatan proses baru oleh akun Administrator di host `winsvrad-soclab`. Proses baru adalah `cmd.exe` dengan argumen `/c "echo powershell.exe -ExecutionPolicy Bypass -Command Write-Output Mweheheh"`.

Referensi ATT&CK menunjukkan bahwa perilaku ini konsisten dengan teknik T1059.001 (PowerShell) dan T1059.003 (Windows Command Shell), yang melibatkan penggunaan PowerShell dan cmd.exe untuk menjalankan perintah atau skrip. Selain itu, perilaku ini juga konsisten dengan teknik T1202 (Indirect Command Execution), di mana utilitas Windows digunakan untuk menghindari deteksi.

## Analisis Dampak

- Aktivitas mencurigakan yang terdeteksi menunjukkan potensi eksekusi skrip tanpa batasan kebijakan, namun dampak aktual belum dapat dipastikan.
- Potensi dampak termasuk pelaksanaan kode jahat atau aktivitas penjelajahan sistem.

## Rekomendasi

1. **Investigasi Lanjutan**: Verifikasi apakah proses `cmd.exe` yang terdeteksi memiliki indikator lain dari aktivitas mencurigakan, seperti eksekusi file berbahaya.
2. **Pembatasan Akses**: Jika diperlukan, isolasikan host atau akun Administrator untuk mencegah penyebaran potensial.
3. **Memonitor Aktivitas**: Pasang pemantauan tambahan pada host terkait untuk mendeteksi aktivitas mencurigakan lainnya.

---

Laporan ini berfokus pada bukti yang ada dan tidak membuat kesimpulan definitif tentang kompromi sistem tanpa bukti lebih lanjut.
