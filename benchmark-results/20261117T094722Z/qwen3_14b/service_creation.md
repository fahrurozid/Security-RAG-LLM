# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: Deteksi Penciptaan Layanan Windows yang Mencurigakan
- Kategori Insiden: Pemeliharaan (Persistence)
- Tanggal & Waktu: 2026-11-17 09:14:58
- Log Source: Windows EventChannel (Event ID 4688)
- Source IP: Informasi tidak tersedia
- Destination IP: 192.168.51.146
- Destination Port: Informasi tidak tersedia
- Host / Agent: winsvrad-soclab
- Severity: Medium
- Wazuh Rule ID: 100249
- Status Mitigasi: Informasi tidak tersedia
- MITRE Framework: T1543.003 - Windows Service

## Analisis Insiden

Ditemukan aktivitas penciptaan layanan Windows yang mencurigakan pada host **winsvrad-soclab** (IP: 192.168.51.146) pada tanggal **2026-11-17 pukul 09:14:58**. Proses ini dilakukan melalui **cmd.exe** dengan perintah `sc.exe create TestService binPath= C:\Windows\System32\notepad.exe`, yang diinisiasi oleh pengguna **Administrator**. Berdasarkan referensi **MITRE ATT&CK T1543.003**, aktivitas ini dapat dikaitkan dengan upaya **pemeliharaan (persistence)** melalui penciptaan layanan Windows yang mungkin digunakan untuk menjalankan payload secara berulang.

Tidak ditemukan indikasi langsung bahwa layanan tersebut memiliki keberadaan yang mencurigakan atau mengandung payload jahat, namun adanya pembuatan layanan baru dengan jalur eksekusi yang tidak biasa (menggunakan **notepad.exe**) memerlukan investigasi lebih lanjut. Tidak ada indikasi aktivitas **clearing event logs** atau **masquerade** yang terdeteksi dalam log yang tersedia.

## Analisis Dampak

- **Aktual:** Tidak ada bukti bahwa layanan yang dibuat memiliki aktivitas jahat atau berdampak langsung terhadap sistem.
- **Potensial:** Jika layanan tersebut digunakan untuk menjalankan payload jahat di masa depan, dapat menjadi titik masuk untuk **pemeliharaan** atau **eksploitasi lebih lanjut**.

## Rekomendasi

1. **Investigasi lebih lanjut** terhadap layanan **TestService** yang baru dibuat, termasuk memverifikasi jalur eksekusi dan memastikan bahwa **notepad.exe** tidak digunakan untuk tujuan tidak sah.
2. **Verifikasi aktivitas pengguna Administrator** dan memastikan bahwa akses tersebut tidak disalahgunakan.
3. **Pemantauan terus-menerus** terhadap penciptaan layanan baru dan aktivitas **sc.exe** atau **PowerShell** yang mencurigakan, dengan mempertimbangkan rekomendasi dari **D3FEND D3-SCP** untuk membatasi modifikasi konfigurasi sistem hanya kepada pengguna yang berwenang.
