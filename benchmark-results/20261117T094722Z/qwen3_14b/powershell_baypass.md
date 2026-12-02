# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: Deteksi Eksekusi PowerShell dengan Bypass Execution Policy
- Kategori Insiden: Deteksi Potensial
- Tanggal & Waktu: 2026-11-17 09:18:27
- Log Source: Windows EventChannel (Event ID 4688)
- Source IP: Informasi tidak tersedia
- Destination IP: 192.168.51.146
- Destination Port: Informasi tidak tersedia
- Host / Agent: winsvrad-soclab (IP: 192.168.51.146)
- Severity: Medium (Skor: 52.44)
- Wazuh Rule ID: 100256
- Status Mitigasi: Informasi tidak tersedia
- MITRE Framework: T1059.001 (PowerShell), T1059.003 (Windows Command Shell)

## Analisis Insiden

Ditemukan aktivitas eksekusi PowerShell dengan bypass execution policy pada host **winsvrad-soclab** (IP: 192.168.51.146) pada tanggal **2026-11-17 pukul 09:18:27**. Berdasarkan log Windows Event ID 4688, proses **cmd.exe** dijalankan dengan perintah **"echo powershell.exe -ExecutionPolicy Bypass -Command Write-Output Mweheheh"**, yang menunjukkan upaya untuk menonaktifkan kebijakan eksekusi PowerShell. Aktivitas ini konsisten dengan **T1059.001 (PowerShell)** dan **T1059.003 (Windows Command Shell)** dari MITRE ATT&CK, yang menggambarkan penggunaan PowerShell dan shell Windows untuk eksekusi perintah.

Tidak ditemukan indikasi aktivitas yang jelas mencurigakan atau indikator serangan yang terkonfirmasi. Namun, aktivitas ini dapat menjadi indikasi awal dari upaya eksploitasi atau pengujian oleh pelaku yang memiliki akses administrator. Tidak ada referensi D3FEND yang relevan untuk diterapkan dalam konteks mitigasi.

## Analisis Dampak

- **Aktual:** Tidak ada bukti bahwa sistem telah dikompromikan atau data telah terganggu.
- **Potensial:** Jika eksekusi PowerShell ini dilakukan oleh pelaku jahat, dapat menjadi pintu masuk untuk aktivitas lebih lanjut seperti eksploitasi, pencurian data, atau pemasangan malware.

## Rekomendasi

1. **Investigasi lebih lanjut** untuk memverifikasi apakah aktivitas ini dilakukan oleh pelaku jahat atau hanya bagian dari pengujian internal.
2. **Analisis log sistem** sekitar waktu kejadian untuk mencari indikasi aktivitas lain yang mencurigakan.
3. **Evaluasi kebijakan eksekusi PowerShell** dan pastikan bahwa hanya pengguna yang sah dan perintah yang diperlukan yang diizinkan. Pertimbangkan penerapan D3FEND untuk memperkuat kontrol kebijakan eksekusi.
