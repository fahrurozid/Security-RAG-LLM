# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: Suspicious Network Discovery Activity
- Kategori Insiden: Network Reconnaissance
- Tanggal & Waktu: 2026-11-17 09:18:01
- Log Source: Windows Security Event Log (Event ID 4688)
- Source IP: Informasi tidak tersedia
- Destination IP: 192.168.51.148
- Destination Port: Informasi tidak tersedia
- Host / Agent: win-soclab (192.168.51.148)
- Severity: Medium
- Wazuh Rule ID: 100244
- Status Mitigasi: Informasi tidak tersedia
- MITRE Framework: T1057 (Process Discovery)

## Analisis Insiden

Dalam insiden ini, terdeteksi eksekusi proses `arp -a` oleh aplikasi `device-sense.exe` yang berada di direktori Acronis Agent. Proses ini dilakukan dengan token elevasi (elevated token) yang menunjukkan bahwa eksekusi dilakukan dengan hak akses tinggi. Berdasarkan informasi dari log Windows Event ID 4688, proses ini dilakukan oleh akun `WIN-SOCLAB$` dari domain `WORKGROUP`. 

Berdasarkan referensi ATT&CK T1057 (Process Discovery), aktivitas ini dapat dikaitkan dengan upaya untuk memperoleh informasi tentang proses yang berjalan di sistem, yang sering dilakukan oleh pelaku ancaman untuk memahami lingkungan target. Namun, tidak ada bukti langsung yang menunjukkan bahwa aktivitas ini dilakukan oleh pihak yang tidak sah atau sebagai bagian dari serangan. 

Referensi D3FEND D3-SCA (System Call Analysis) dapat digunakan sebagai pendekatan untuk memantau dan menganalisis apakah proses ini menunjukkan perilaku yang tidak sah melalui analisis panggilan sistem.

## Analisis Dampak

- Aktual: Tidak ada dampak yang terkonfirmasi berdasarkan bukti yang tersedia.
- Potensi: Jika aktivitas ini dilakukan sebagai bagian dari proses pencarian jaringan, dapat menjadi indikasi awal dari upaya intrusi atau pergerakan lateral.

## Rekomendasi

1. Lakukan investigasi lebih lanjut untuk memverifikasi apakah aktivitas ini dilakukan oleh pihak yang tidak sah atau sebagai bagian dari proses yang sah.
2. Analisis log sistem dan proses lain yang terkait dengan `device-sense.exe` untuk memastikan tidak ada aktivitas mencurigakan lainnya.
3. Pertimbangkan penerapan D3FEND D3-SCA (System Call Analysis) untuk memantau dan mendeteksi perilaku tidak sah dari proses yang berjalan.
