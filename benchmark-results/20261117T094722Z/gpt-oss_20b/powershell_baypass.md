# Incident Report (IR)

## Informasi Insiden

- **Nama Insiden:** PowerShell Execution Policy Bypass Attempt via cmd.exe  
- **Kategori Insiden:** Command and Scripting Interpreter Abuse  
- **Tanggal & Waktu:** 2026‑11‑17T09:18:27.921059200Z  
- **Log Source:** EventChannel (Windows Security)  
- **Source IP:** Tidak tersedia  
- **Destination IP:** 192.168.51.146  
- **Destination Port:** Tidak tersedia  
- **Host / Agent:** winsvrad-soclab  
- **Severity:** 15  
- **Wazuh Rule ID:** 100256  
- **Status Mitigasi:** Tidak tersedia  
- **MITRE Framework:**
  - T1059.001 – PowerShell
  - T1059.003 – Windows Command Shell
  - T1202 – Indirect Command Execution

## Analisis Insiden

Pada tanggal 17 November 2026 jam 09:18:27 UTC, event ID 4688 menunjukkan pembuatan proses `cmd.exe` oleh `powershell.exe`. Perintah yang dijalankan adalah `"C:\Windows\system32\cmd.exe" /c "echo powershell.exe -ExecutionPolicy Bypass -Command Write-Output Mweheheh"`. Log ini secara eksplisit mencatat upaya melewati kebijakan eksekusi PowerShell dengan menggunakan opsi `-ExecutionPolicy Bypass`. Perilaku ini sesuai dengan teknik ATT&CK T1059.001 (PowerShell) dan T1059.003 (Windows Command Shell), serta T1202 (Indirect Command Execution) karena penggunaan cmd untuk memicu bypass kebijakan. Tidak ada indikasi bahwa skrip berbahaya dieksekusi atau file dibuat, sehingga belum dapat dipastikan serangan berhasil. Namun aktivitas ini mencurigakan dan menunjukkan potensi eksploitasi kebijakan keamanan.

## Analisis Dampak

- **Dampak aktual:** Hanya tercatat pembuatan proses; tidak ada bukti eksekusi skrip berbahaya atau perubahan sistem.  
- **Potensi dampak:** Jika bypass berhasil, dapat memungkinkan pengeksekusian skrip dengan hak istimewa penuh, membuka peluang untuk persisten, lateral movement, atau pencurian data.

## Rekomendasi

1. Lakukan investigasi lanjutan terhadap log PowerShell dan audit policy untuk memastikan apakah kebijakan bypass berfungsi dan apakah ada skrip tambahan yang dijalankan.  
2. Perkuat kebijakan eksekusi PowerShell (misalnya set ke `AllSigned` atau `RemoteSigned`) dan aktifkan logging detail untuk cmd.exe serta powershell.exe.  
3. Pantau aktivitas proses `cmd.exe` dan `powershell.exe` secara real‑time; bila pola serupa terdeteksi, isolasi host dan lakukan analisis forensik lebih lanjut.
