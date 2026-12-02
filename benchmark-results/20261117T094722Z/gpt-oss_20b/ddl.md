# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: **Potential Remote Access Malware Execution via cmd.exe**  
- Kategori Insiden: **Malware Execution / Command Shell Abuse**  
- Tanggal & Waktu: **2026‑11‑12T03:47:17Z**  
- Log Source: **Windows Security Event Channel (Event ID 4688)**  
- Source IP: **Informasi tidak tersedia**  
- Destination IP: **192.168.51.146**  
- Destination Port: **Informasi tidak tersedia**  
- Host / Agent: **winsvrad-soclab**  
- Severity: **15**  
- Wazuh Rule ID: **100242**  
- Status Mitigasi: **Informasi tidak tersedia**  
- MITRE Framework: **T1059.003 – Windows Command Shell**

## Analisis Insiden

Pada 12 November 2026 jam 03:47:17 UTC, sistem *winsvrad-soclab* mencatat pembuatan proses baru (Event ID 4688). Proses tersebut adalah `cmd.exe` yang dijalankan oleh `powershell.exe` dengan argumen `/c "echo rundll32.exe suspicious.dll,PlugXPayload"`. Log menunjukkan bahwa perintah ini hanya mengeksekusi *echo* string dan tidak memanggil `rundll32.exe` atau memuat `suspicious.dll`. Namun, pola penggunaan cmd.exe untuk menjalankan perintah yang mengacu pada DLL berpotensi remote‑access (PlugX) sesuai dengan deskripsi rule Wazuh.  

Kegiatan ini konsisten dengan teknik ATT&CK **T1059.003 – Windows Command Shell**, di mana adversary memanfaatkan shell Windows untuk mengeksekusi perintah atau payload. Tidak ada bukti tambahan bahwa DLL tersebut benar-benar dimuat atau dijalankan, sehingga tidak dapat dipastikan serangan berhasil.  

Tidak ditemukan referensi D3FEND yang secara langsung relevan dengan aktivitas ini.

## Analisis Dampak

- **Dampak aktual:** Saat ini belum terdeteksi pemuatan `suspicious.dll` atau eksekusi `rundll32.exe`; tidak ada bukti kerusakan sistem atau data.  
- **Potensi dampak:** Jika perintah tersebut dieksekusi, dapat membuka jalur remote access melalui PlugX payload, memungkinkan lateral movement dan exfiltrasi data. Investigasi lanjutan diperlukan untuk menilai risiko lebih lanjut.

## Rekomendasi

1. **Investigasi proses selanjutnya** – Periksa log sistem setelah timestamp ini untuk keberadaan `rundll32.exe` atau `suspicious.dll`.  
2. **Verifikasi integritas file** – Lakukan pemindaian malware dan perbandingan hash pada `suspicious.dll` (jika ada) serta direktori terkait.  
3. **Tingkatkan monitoring** – Konfigurasikan alert untuk setiap eksekusi `rundll32.exe` dengan parameter yang mencurigakan, serta penggunaan cmd.exe yang tidak biasa di host ini.
