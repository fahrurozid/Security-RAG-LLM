# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: **File Archiving via 7z.exe pada winsvrad-soclab**  
- Kategori Insiden: **Command Execution – Data Staging**  
- Tanggal & Waktu: **2026‑11‑17T09:18:12.199163400Z**  
- Log Source: **windows_eventchannel (EventChannel)**  
- Source IP: **Tidak tersedia**  
- Destination IP: **192.168.51.146**  
- Destination Port: **Tidak tersedia**  
- Host / Agent: **winsvrad-soclab**  
- Severity: **15**  
- Wazuh Rule ID: **100254**  
- Status Mitigasi: **Informasi tidak tersedia**  
- MITRE Framework: **T1059.003 – Windows Command Shell, T1059.001 – PowerShell**

## Analisis Insiden

Pada 17 November 2026 jam 09:18:12 UTC terdeteksi pembuatan proses `cmd.exe` oleh `powershell.exe`. Perintah yang dijalankan adalah:

```
"C:\Windows\system32\cmd.exe" /c "echo 7z.exe a C:\Users\Public\Documents\archive.7z C:\Users\Public\Documents\*.txt"
```

Peristiwa ini menunjukkan penggunaan shell Windows (T1059.003) dan PowerShell (T1059.001) untuk memanggil utilitas kompresi `7z.exe` yang mengarsipkan semua file `.txt` di direktori publik ke dalam arsip `archive.7z`. Analytic 1458, yang mendeteksi penggunaan alat kompresi seperti 7z.exe sebagai indikasi persiapan exfiltrasi data, relevan dengan aktivitas ini.

Tidak ada bukti tambahan mengenai transfer data keluar atau pembersihan log. Oleh karena itu, aktivitas tersebut masih bersifat **spekulatif**: dapat merupakan proses backup sah atau persiapan exfiltrasi. Penilaian awal menunjukkan bahwa kejadian ini **mencurigakan** dan memerlukan investigasi lebih lanjut.

## Analisis Dampak

- **Dampak aktual:** Tidak terdeteksi adanya transfer data keluar, perubahan sistem, atau kehilangan data pada saat peristiwa.
- **Potensi dampak:** Jika aktivitas tersebut merupakan persiapan exfiltrasi, arsip berisi file `.txt` dapat diekstraksi dan dikirim ke entitas eksternal, menimbulkan risiko kebocoran data.

## Rekomendasi

1. **Investigasi proses lanjutan** – Tinjau log jaringan untuk aktivitas keluar setelah perintah `7z.exe`, serta audit file `archive.7z` untuk memastikan tidak ada konten sensitif yang tidak sah.
2. **Verifikasi integritas 7z.exe** – Pastikan binary tersebut berasal dari sumber tepercaya dan belum dimodifikasi; bandingkan hash dengan referensi resmi.
3. **Pantau dan batasi penggunaan utilitas kompresi** – Implementasikan kebijakan pemantauan atau pembatasan pada eksekusi `7z.exe` dan perintah serupa, serta aktifkan logging tambahan untuk proses yang memanggil alat tersebut.

---
