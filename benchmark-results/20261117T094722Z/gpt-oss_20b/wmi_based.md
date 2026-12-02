# Incident Report (IR)

## Informasi Insiden
- **Nama Insiden:** WMI-based Process Creation Detected  
- **Kategori Insiden:** Execution / Command Shell  
- **Tanggal & Waktu:** 2026‑11‑17T09:18:20.513Z  
- **Log Source:** windows_eventchannel  
- **Source IP:** Informasi tidak tersedia  
- **Destination IP:** 192.168.51.146  
- **Destination Port:** Informasi tidak tersedia  
- **Host / Agent:** winsvrad-soclab  
- **Severity:** Wazuh Level 15  
- **Wazuh Rule ID:** 100255  
- **Status Mitigasi:** Informasi tidak tersedia  
- **MITRE Framework:** T1047, T1059.003  

## Analisis Insiden
Log EventID 4688 menunjukkan proses baru `cmd.exe` dibuat oleh `powershell.exe` dengan hak Administrator pada host `winsvrad-soclab`. Perintah yang dijalankan adalah  
```
"C:\Windows\system32\cmd.exe" /c "echo wmic.exe /node:192.168.51.150 process call create notepad.exe"
```  
Perintah ini memanggil `wmic.exe` untuk mengeksekusi perintah remote pada host 192.168.51.150, yang merupakan upaya penggunaan Windows Management Instrumentation (WMI) untuk eksekusi jarak jauh.  

- **T1047 – Windows Management Instrumentation**: Observed melalui pemanggilan `wmic.exe`.  
- **T1059.003 – Windows Command Shell**: Observed karena pembuatan proses `cmd.exe` dan penggunaan shell command line.  

Tidak ada bukti bahwa perintah WMI berhasil dijalankan pada host target, tidak ada indikasi persistence atau lateral movement yang terdeteksi dalam log ini. Aktivitas ini bersifat mencurigakan karena menggunakan mekanisme administratif (WMI) untuk eksekusi remote, namun belum dapat dipastikan apakah tujuan tersebut berbahaya.

## Analisis Dampak
1. **Dampak Aktual:** Tidak ada bukti bahwa proses `notepad.exe` berhasil dibuat di host target atau data sensitif diekstraksi.  
2. **Potensi Dampak:** Jika perintah WMI berhasil, dapat membuka jalur eksekusi jarak jauh yang memungkinkan peluncuran payload berbahaya pada host target, serta potensi eskalasi hak akses.

## Rekomendasi
1. **Verifikasi Eksekusi Remote** – Periksa log keamanan dan proses aktif di host 192.168.51.150 untuk memastikan apakah `wmic.exe` dieksekusi dan mengeksekusi perintah `notepad.exe`.  
2. **Pantau Kegiatan WMI & Port Administratif** – Aktifkan monitoring pada port 135 (DCOM) dan 5985/5986 (WinRM) serta audit event WMI untuk mendeteksi aktivitas serupa di masa depan.  
3. **Tinjau Kebijakan Akses WMI** – Batasi penggunaan `wmic.exe` hanya kepada akun yang terverifikasi, dan pertimbangkan penerapan kontrol akses berbasis peran (RBAC) pada layanan WMI serta pembatasan eksekusi PowerShell dari sumber tidak terpercaya.
