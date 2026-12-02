# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: Suspicious Network Discovery Activity Detected
- Kategori Insiden: Network Reconnaissance
- Tanggal & Waktu: 2026-11-17T09:18:01.7617592Z
- Log Source: Security Event Channel
- Source IP: Tidak tersedia di event
- Destination IP: 192.168.51.148
- Destination Port: Tidak tersedia dalam log
- Host / Agent: win-soclab (IP: 192.168.51.148)
- Severity: Medium
- Wazuh Rule ID: 100244
- Status Mitigasi: Tidak ditemukan
- MITRE Framework: T1003, T1057

## Analisis Insiden

Aktivitas yang terdeteksi melibatkan eksekusi perintah oleh proses `device-sense.exe` untuk memeriksa informasi jaringan. Perintah yang dieksekusi adalah `arp -a`, yang biasanya digunakan untuk mengidentifikasi alamat IP dan alamat MAC dari perangkat di lingkungan jaringan lokal.

Berdasarkan MITRE ATT&CK, aktivitas ini sesuai dengan teknik T1057 (Process Discovery) dan T1003 (OS Credential Dumping). Perintah `arp -a` dapat digunakan untuk mendapatkan informasi tentang perangkat yang terhubung di jaringan, yang merupakan bagian dari proses penelusuran jaringan.

## Analisis Dampak

- Aktual: Tidak ada bukti kompromisi sistem atau kehilangan data.
- Potensi: Informasi jaringan dapat digunakan untuk merencanakan serangan lanjutan, seperti lateral movement.

Investigasi lanjutan diperlukan untuk memverifikasi apakah informasi ini telah disalin dan digunakan oleh penyerang.

## Rekomendasi

1. **Investigasi Lanjutan**: Lakukan analisis lebih mendalam pada proses `device-sense.exe` dan perintah yang dieksekusinya.
2. **Pemantauan Jaringan**: Tingkatkan pemantauan jaringan untuk deteksi dini aktivitas mencurigakan lainnya.
3. **Pengujian Keamanan**: Lakukan pengujian keamanan terhadap perangkat yang terlibat untuk memastikan tidak ada kerentanan yang dapat dimanfaatkan oleh penyerang.

## Catatan
- MITRE ATT&CK dan D3FEND digunakan sebagai konteks, bukan bukti bahwa aktivitas tersebut berhasil dilakukan.
