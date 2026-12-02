# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: Aktivitas Jaringan Mencurigakan
- Kategori Insiden: Deteksi Aktivitas Jaringan
- Tanggal & Waktu: 2026-11-17T09:18:01.761Z
- Log Source: Windows Security Auditing (Event ID 4688)
- Source IP: Informasi tidak tersedia di event
- Destination IP: 192.168.51.148
- Destination Port: Informasi tidak tersedia di event
- Host / Agent: win-soclab
- Severity: Medium (Skor Risiko: 58.64)
- Wazuh Rule ID: 100244
- Status Mitigasi: Informasi tidak tersedia
- MITRE Framework:
  - ATT&CK: T1003, T1057

## Analisis Insiden

Aktivitas mencurigakan terdeteksi pada sistem win-soclab yang menjalankan perintah `arp -a` melalui proses `device-sense.exe`. Perintah ini digunakan untuk mendeteksi dan memeriksa informasi jaringan, seperti alamat IP dan MAC address dari perangkat terhubung di jaringan lokal. Event ini mencurigakan karena sering kali digunakan oleh pelaku kejahatan siber untuk mengumpulkan informasi tentang struktur jaringan internal.

Referensi ATT&CK T1057 (Process Discovery) relevan dengan aktivitas ini, yang melibatkan penggunaan perintah `arp -a` sebagai bagian dari upaya penjelajahan dan pemetaan jaringan. Namun, tidak ada bukti langsung bahwa teknik OS Credential Dumping (T1003) berhasil dilakukan berdasarkan event ini.

## Analisis Dampak

- Aktivitas mencurigakan dapat memberikan informasi penting kepada pelaku kejahatan siber tentang struktur jaringan internal.
- Potensi dampak termasuk identifikasi target potensial dan persiapan untuk serangan lateral atau intrusi lebih lanjut.

## Rekomendasi

1. **Investigasi Lanjutan**: Selidiki aktivitas mencurigakan ini secara mendalam, termasuk memeriksa log jaringan dan sistem lainnya untuk melihat apakah ada indikasi serangan lebih lanjut.
2. **Pemantauan Jaringan**: Tingkatkan pemantauan jaringan untuk mendeteksi aktivitas mencurigakan yang mirip dengan ini di masa depan.
3. **Penyediaan Informasi**: Berikan informasi tambahan kepada tim SOC tentang alasan penggunaan perintah `arp -a` oleh proses `device-sense.exe` dan apakah hal tersebut normal dalam lingkungan kerja.

---

Laporan ini berfokus pada aktivitas yang teramati dan bukan pada kesimpulan definitif mengenai serangan atau kompromi sistem. Investigasi lebih lanjut diperlukan untuk memvalidasi dugaan dan menentukan langkah selanjutnya.
