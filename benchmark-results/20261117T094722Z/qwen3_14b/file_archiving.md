# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: Aktivitas Pengarsipan File
- Kategori Insiden: Deteksi Aktivitas Potensial
- Tanggal & Waktu: 2026-11-17 09:18:12
- Log Source: Windows Security Event Log (Event ID 4688)
- Source IP: Informasi tidak tersedia
- Destination IP: 192.168.51.146
- Destination Port: Informasi tidak tersedia
- Host / Agent: winsvrad-soclab
- Severity: Medium
- Wazuh Rule ID: 100254
- Status Mitigasi: Informasi tidak tersedia
- MITRE Framework: T1059.003 – Windows Command Shell

## Analisis Insiden

Aktivitas yang terdeteksi adalah eksekusi perintah `cmd.exe` dengan parameter `/c echo 7z.exe a C:\\Users\\Public\\Documents\\archive.7z C:\\Users\\Public\\Documents\\*.txt`, yang menunjukkan upaya untuk mengarsipkan file teks dari direktori `C:\\Users\\Public\\Documents` ke dalam file `.7z` di lokasi yang sama. Perintah ini dijalankan oleh pengguna Administrator melalui proses `powershell.exe`, yang menunjukkan kemungkinan penggunaan shell untuk eksekusi perintah. Berdasarkan referensi MITRE ATT&CK T1059.003, aktivitas ini konsisten dengan pola penggunaan Windows Command Shell untuk eksekusi perintah. Tidak ada indikasi langsung dari upaya penghapusan log atau manipulasi sistem, sehingga aktivitas ini masih perlu diverifikasi lebih lanjut untuk menentukan apakah merupakan aktivitas mencurigakan atau bagian dari proses normal.

## Analisis Dampak

- Aktivitas ini belum menunjukkan dampak aktual terhadap sistem, seperti kompromi data atau gangguan layanan.
- Potensi dampak meliputi penggunaan sumber daya sistem untuk pengarsipan file, serta kemungkinan upaya penyamaran aktivitas melalui penggunaan shell, meskipun belum terbukti.

## Rekomendasi

1. Lakukan investigasi lebih lanjut untuk memverifikasi apakah pengarsipan file ini merupakan bagian dari proses normal atau aktivitas mencurigakan.
2. Periksa log Windows Event Viewer untuk mencari indikasi aktivitas lain yang mungkin terkait, seperti penghapusan log atau eksekusi perintah tidak biasa.
3. Pastikan bahwa pengguna Administrator memiliki akses yang sesuai dan bahwa aktivitas ini dilakukan secara sah. Jika diperlukan, batasi akses atau isolasi host untuk investigasi lebih lanjut.
