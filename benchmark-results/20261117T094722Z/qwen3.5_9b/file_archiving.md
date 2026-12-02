# Incident Report (IR)

## Informasi Insiden
- Nama Insiden: Aktivitas Pengarsipan File oleh Administrator Lokal
- Kategori Insiden: Suspicious Activity / Data Archiving
- Tanggal & Waktu: 17 November 2026, 09:18:12 UTC
- Log Source: Windows Security Event Channel (Event ID 4688)
- Source IP: Tidak tersedia di event
- Destination IP: 192.168.51.146
- Destination Port: N/A
- Host / Agent: winsvrad-soclab (IP: 192.168.51.146)
- Severity: Medium (Skor Risiko Wazuh: 52.44)
- Wazuh Rule ID: 100254
- Status Mitigasi: Belum dilakukan mitigasi otomatis oleh sistem
- MITRE Framework: T1059.003 (Windows Command Shell), AN1458

## Analisis Insiden
Alert ini mendeteksi aktivitas pembuatan proses baru di host `winsvrad-soclab` yang dijalankan oleh pengguna lokal berwenang (`Administrator`). Bukti dari log Windows Event ID 4688 menunjukkan bahwa PowerShell digunakan untuk memanggil perintah CMD, yang kemudian mengeksekusi utilitas kompresi eksternal bernama `7z.exe`. Perintah spesifiknya adalah `"echo 7z.exe a C:\\Users\\Public\\Documents\\archive.7z C:\\Users\\Public\\Documents\\*.txt"`, yang bertujuan mengompres seluruh file teks di folder dokumen publik menjadi satu arsip `.7z` dan menyimpannya ke lokasi yang sama.

Aktivitas ini secara teknis konsisten dengan teknik **MITRE ATT&CK T1059.003 (Windows Command Shell)**, karena melibatkan penggunaan shell CMD untuk eksekusi perintah, meskipun tujuannya adalah pengarsipan data. Selain itu, pola perilaku ini sangat sesuai dengan **Analytic MITRE AN1458**, yang dirancang khusus untuk mendeteksi aktivitas pengarsipan file sebelum potensi eksfiltrasi data.

Meskipun akun `Administrator` digunakan dan level aksesnya tinggi (Full Token), konteks log menunjukkan bahwa proses penciptaan (`Creator Process`) berasal dari PowerShell lokal, bukan koneksi remote mencurigakan atau malware yang dikenal. Namun, penggunaan utilitas kompresi pihak ketiga (`7z.exe`) oleh pengguna dengan hak istimewa tertinggi untuk mengemas seluruh direktori dokumen publik dalam waktu singkat merupakan perilaku anomali (User Behavior Anomaly) yang patut diwaspadai sebagai indikasi persiapan eksfiltrasi data atau aktivitas insider threat. Tidak ada bukti bahwa log sistem dibersihkan setelah kejadian ini terjadi berdasarkan event yang tersedia saat ini.

## Analisis Dampak
- **Dampak Aktual:** Belum dapat dipastikan secara definitif karena arsip belum tentu telah dikirim keluar (eksfiltrasi). Namun, file-file asli di `C:\Users\Public\Documents` sedang dalam proses dikompres dan berpotensi kehilangan integritas jika operasi selesai tanpa kendali.
- **Potensi Dampak:** Jika aktivitas ini dilanjutkan atau merupakan bagian dari serangan yang lebih besar, dapat terjadi kebocoran data sensitif (data exfiltration) melalui pengiriman file arsip `.7z` ke server eksternal. Selain itu, penggunaan akun Administrator untuk manipulasi massal pada folder publik meningkatkan risiko penyalahgunaan hak akses internal.

## Rekomendasi
1. **Verifikasi Tujuan Arsip:** Segera periksa apakah file `archive.7z` telah dibuat dan identifikasikan tujuan transfernya (apakah melalui email, cloud storage pribadi, atau koneksi jaringan lain). Isolasi host jika ditemukan indikasi pengiriman data ke alamat IP yang tidak dikenal.
2. **Investigasi Konteks Pengguna Administrator:** Lakukan audit aktivitas akun `Administrator` pada domain `WINSVRAD-SOCLAB`. Verifikasi apakah pengguna ini adalah entitas internal sah dan pastikan bahwa penggunaan hak istimewa tinggi untuk pengarsipan massal bukan merupakan prosedur operasional standar (SOP) yang disengaja.
3. **Pembatasan Hak Akses & Pemantauan:** Pertimbangkan prinsip *Least Privilege* dengan membatasi akses administratif pada akun harian jika memungkinkan, atau perketat aturan deteksi Wazuh/EDR untuk mengaktifkan alarm real-time saat utilitas kompresi eksternal (seperti `7z.exe`, `rar.exe`) dijalankan oleh proses yang bukan berasal dari aplikasi resmi manajemen data.
