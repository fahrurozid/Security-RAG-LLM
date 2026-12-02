# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: **Enumerasi Pengguna dan Hak Istimewa via cmd.exe**  
- Kategori Insiden: **Discovery – Enumerasi Pengguna & Privilege**  
- Tanggal & Waktu: 2026‑11‑17T09:18:04.833565900Z (UTC)  
- Log Source: EventChannel (Windows Security Auditing)  
- Source IP: Informasi tidak tersedia  
- Destination IP: 192.168.51.146  
- Destination Port: Informasi tidak tersedia  
- Host / Agent: winsvrad-soclab  
- Severity: 15 (Wazuh level)  
- Wazuh Rule ID: 100253  
- Status Mitigasi: Informasi tidak tersedia  
- MITRE Framework:  
  - T1059.003 – Windows Command Shell  
  - T1059.001 – PowerShell  

## Analisis Insiden

Pada tanggal 17 November 2026, event Security Auditing (Event ID 4688) menunjukkan pembuatan proses `cmd.exe` oleh `powershell.exe`. Perintah yang dijalankan adalah `"C:\Windows\system32\cmd.exe" /c "echo whoami.exe /all"`, yang secara eksplisit meminta informasi tentang semua akun pengguna dan hak istimewa mereka. Subjek pembuat proses adalah akun Administrator (`S-1-5-21…-500`), menunjukkan bahwa eksekusi dilakukan dengan token administratif penuh.

Perilaku ini konsisten dengan teknik ATT&CK **T1059.003 Windows Command Shell** (penggunaan cmd.exe untuk menjalankan perintah) dan **T1059.001 PowerShell** (penggunaan powershell.exe sebagai proses induk). Tidak ada indikasi bahwa log dihapus atau aktivitas lain yang menunjukkan niat jahat; aktivitas ini dapat merupakan tindakan administratif normal, namun juga dapat menjadi bagian dari fase discovery oleh penyerang.

## Analisis Dampak

- **Dampak Aktual:** Saat ini tidak terdeteksi kerusakan sistem atau kehilangan data.  
- **Potensi Dampak:** Enumerasi hak istimewa dapat memfasilitasi pergerakan lateral jika akun Administrator sudah dikompromikan, sehingga meningkatkan risiko akses tidak sah ke sumber daya lain.

## Rekomendasi

1. **Verifikasi Legitimasi** – Tinjau log tambahan dan audit aktivitas administrator untuk memastikan bahwa eksekusi ini memang bagian dari tugas rutin.  
2. **Terapkan Prinsip Least Privilege** – Pastikan akun Administrator hanya memiliki hak yang diperlukan; pertimbangkan penggunaan akun terbatas untuk tugas administratif.  
3. **Pantau Pola Enumerasi** – Konfigurasikan pemantauan berkelanjutan terhadap perintah `whoami /all` atau aktivitas serupa, dan tetapkan alert bila terjadi frekuensi tinggi atau pada waktu tidak biasa.

---
