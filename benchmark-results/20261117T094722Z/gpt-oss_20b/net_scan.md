# Incident Report (IR)

## Informasi Insiden

- **Nama Insiden:** Suspicious Network Discovery via ARP  
- **Kategori Insiden:** Reconnaissance / Discovery  
- **Tanggal & Waktu:** 2026‑11‑17 09:18:01 UTC  
- **Log Source:** Windows Security EventChannel  
- **Source IP:** Informasi tidak tersedia  
- **Destination IP:** 192.168.51.148  
- **Destination Port:** Informasi tidak tersedia  
- **Host / Agent:** win-soclab  
- **Severity:** Medium (Wazuh level 16)  
- **Wazuh Rule ID:** 100244  
- **Status Mitigasi:** Informasi tidak tersedia  
- **MITRE Framework:** Tidak ada MITRE ATT&CK yang dinilai relevan berdasarkan bukti alert.  

## Analisis Insiden

Pada jam 09:18 UTC tanggal 17 November 2026, host *win‑soclab* mencatat pembuatan proses `ARP.EXE` dengan perintah `arp -a`. Proses ini dijalankan oleh `device-sense.exe` dari Acronis Agent. Perintah `arp -a` menampilkan tabel ARP lokal dan dapat digunakan untuk mengidentifikasi perangkat yang terhubung ke jaringan, sehingga merupakan aktivitas pencarian jaringan (network discovery).  

Tidak ada indikasi bahwa proses tersebut melakukan dumping kredensial, eksekusi kode berbahaya, atau perpindahan lateral. Berdasarkan data yang tersedia, tidak ada teknik ATT&CK yang secara eksplisit relevan; teknik terkait seperti Network Service Scanning (T1046) atau Remote System Discovery (T1018) tidak termasuk dalam kandidat retrieved. Tidak ditemukan referensi D3FEND yang langsung mendukung konteks ini.  

Kegiatan ini bersifat mencurigakan karena biasanya digunakan oleh penyerang untuk memetakan jaringan internal, namun juga dapat merupakan aktivitas administratif sah. Tanpa bukti tambahan, belum dapat dipastikan apakah ini bagian dari serangan atau operasi normal.

## Analisis Dampak

- **Dampak aktual:** Tidak ada indikasi kerusakan sistem atau kehilangan data pada saat ini.  
- **Potensi dampak:** Jika proses ARP digunakan sebagai langkah awal dalam rekognisi jaringan internal, penyerang berpotensi mengidentifikasi target untuk lateral movement. Investigasi lanjutan diperlukan untuk menilai risiko lebih lanjut.

## Rekomendasi

1. Verifikasi keabsahan Acronis Agent dan kebijakan penggunaan `arp.exe` pada host *win‑soclab*; pastikan tidak ada konfigurasi yang memungkinkan proses ini dijalankan oleh entitas non‑otorisasi.  
2. Pantau aktivitas selanjutnya dari `device-sense.exe` atau `ARP.EXE` untuk mendeteksi pola lateral movement (misalnya pembuatan sesi remote, eksekusi perintah jaringan).  
3. Pertimbangkan penerapan executable allowlisting (D3‑EAL) untuk membatasi pemanggilan `arp.exe` hanya oleh proses yang telah diotorisasi, guna mencegah penggunaan tidak sah dalam aktivitas pencarian jaringan.
