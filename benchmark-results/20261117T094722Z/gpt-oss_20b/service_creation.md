# Incident Report (IR)

## Informasi Insiden
- **Nama Insiden:** Suspicious Windows Service Creation via cmd  
- **Kategori Insiden:** Persistence – Abuse of Windows Services  
- **Tanggal & Waktu:** 2026‑11‑17T09:14:58Z  
- **Log Source:** Windows Event Channel (Security) – Event ID 4688  
- **Source IP:** Tidak tersedia di event  
- **Destination IP:** 192.168.51.146  
- **Destination Port:** Tidak tersedia  
- **Host / Agent:** winsvrad‑soclab  
- **Severity:** 15 (Wazuh level)  
- **Wazuh Rule ID:** 100249  
- **Status Mitigasi:** Informasi tidak tersedia  
- **MITRE Framework:** T1059.003, T1543.003  

## Analisis Insiden
Log Event 4688 menunjukkan proses `cmd.exe` dijalankan oleh PowerShell dengan perintah  
```
"echo sc.exe create TestService binPath= C:\Windows\System32\notepad.exe"
```  
Perintah ini menciptakan layanan Windows bernama **TestService** yang menunjuk ke `notepad.exe`.  
- **T1059.003 (Windows Command Shell)**: penggunaan cmd sebagai shell eksekusi.  
- **T1543.003 (Windows Service)**: pembuatan/ubah layanan untuk tujuan persistensi atau eksekusi berulang.

Tidak ada bukti bahwa layanan tersebut berhasil dibuat atau dijalankan; log hanya mencatat perintah yang dieksekusi. Oleh karena itu, aktivitas ini masih bersifat *suspicious* dan belum dapat dikonfirmasi sebagai serangan aktif.  

D3FEND **D3‑SCP (System Configuration Permissions)** relevan sebagai mitigasi: membatasi hak modifikasi konfigurasi sistem hanya kepada pengguna atau grup tertentu dapat mencegah pembuatan layanan tidak sah.

## Analisis Dampak
1. **Potensi dampak:** Jika layanan berhasil dibuat dan dijalankan, ia dapat menyediakan titik persistensi bagi aktor berbahaya, memungkinkan eksekusi kode dengan hak administratif.
2. **Dampak aktual:** Saat ini belum terverifikasi; investigasi lanjutan diperlukan untuk menentukan apakah layanan tersebut aktif atau tidak.

## Rekomendasi
1. **Verifikasi dan audit**: Periksa keberadaan layanan `TestService` di host winsvrad‑soclab, periksa path eksekusi dan statusnya.
2. **Pantau log selanjutnya**: Cari entri Event 4688 atau proses yang memulai `notepad.exe` dari layanan tersebut untuk memastikan tidak ada aktivitas berbahaya.
3. **Terapkan kontrol hak akses**: Implementasikan kebijakan D3‑SCP dengan membatasi pembuatan/ubah layanan hanya kepada akun administrator terotorisasi dan audit perubahan konfigurasi sistem secara berkala.

---
