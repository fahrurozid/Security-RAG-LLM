# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: Attempted Windows Event Log Clearing via cmd.exe  
- Kategori Insiden: Defense Evasion – Log Cleansing  
- Tanggal & Waktu: 2026‑11‑17T09:17:03.826956200Z  
- Log Source: windows_eventchannel (EventChannel)  
- Source IP: Tidak tersedia di event  
- Destination IP: 192.168.51.146  
- Destination Port: Tidak tersedia  
- Host / Agent: winsvrad-soclab  
- Severity: 15  
- Wazuh Rule ID: 100250  
- Status Mitigasi: Tidak tersedia  
- MITRE Framework: T1059.003 – Windows Command Shell  

## Analisis Insiden

Pada tanggal 17 November 2026, event log Windows (Event ID 4688) mencatat pembuatan proses baru oleh PowerShell dengan nama `cmd.exe`. Perintah yang dijalankan adalah `"C:\Windows\system32\cmd.exe" /c "echo wevtutil.exe cl Security"`. Proses ini diluncurkan dengan hak istimewa Administrator.  

**Fakta teramati:**  
- Pembuatan proses cmd.exe melalui PowerShell.  
- Argumen perintah mencakup string `wevtutil.exe cl Security`, yang merupakan utilitas Windows untuk membersihkan log keamanan.  

**Interpretasi ATT&CK:**  
Teknik T1059.003 (Windows Command Shell) terdeteksi karena penggunaan cmd.exe dengan argumen khusus. Meskipun referensi ke `wevtutil.exe` menunjukkan niat menghapus log, tidak ada bukti bahwa perintah tersebut dieksekusi; hanya di‑echo.  

**Konteks pertahanan D3FEND:**  
Tidak tersedia referensi D3FEND dalam data yang relevan.  

**Penilaian risiko:**  
Aktivitas ini mencurigakan karena melibatkan proses berhak tinggi dan upaya potensial untuk menghapus log keamanan. Namun, tidak ada bukti bahwa log telah dihapus; investigasi lanjutan diperlukan untuk memastikan apakah perintah tersebut dieksekusi atau hanya diuji.

## Analisis Dampak

1. **Dampak aktual:** Tidak terdeteksi penghapusan log keamanan pada saat ini.  
2. **Potensi dampak:** Jika `wevtutil.exe cl Security` dijalankan, semua entri log keamanan akan dihapus, menghambat analisis forensik dan pelacakan aktivitas berbahaya.

## Rekomendasi

1. **Verifikasi eksekusi perintah** – Periksa event log berikutnya untuk menemukan indikasi bahwa `wevtutil.exe` telah dijalankan atau log keamanan telah dikosongkan.  
2. **Pantau penggunaan cmd.exe** – Aktifkan logging detail untuk proses cmd.exe, terutama yang diluncurkan oleh PowerShell dengan hak istimewa Administrator, dan periksa pola serupa di masa mendatang.  
3. **Perkuat kebijakan audit** – Pastikan layanan Event Log berjalan tanpa gangguan, dan audit policy tidak dapat dimodifikasi tanpa otorisasi. Pertimbangkan penerapan mekanisme deteksi perubahan registri atau status layanan yang berkaitan dengan Event Log.
