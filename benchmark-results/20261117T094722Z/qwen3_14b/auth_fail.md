# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: Gagal Autentikasi Berulang di Sistem SSH
- Kategori Insiden: Pencurian Kredensial / Brute Force
- Tanggal & Waktu: 2026-11-17 08:05:35
- Log Source: sshd
- Source IP: 192.168.51.143
- Destination IP: 192.168.51.144
- Destination Port: 55704
- Host / Agent: ubuntu2402-soclab
- Severity: High
- Wazuh Rule ID: 40112
- Status Mitigasi: Tidak dilakukan
- MITRE Framework: T1110.004 (Credential Stuffing)

## Analisis Insiden

Ditemukan aktivitas gagal autentikasi berulang di sistem SSH yang diikuti oleh keberhasilan autentikasi dari IP sumber 192.168.51.143 ke host 192.168.51.144. Bukti pendukung terdapat dalam log Wazuh yang mencatat keberhasilan autentikasi dengan username "haikal" dari IP tersebut. Berdasarkan referensi ATT&CK T1110.004, aktivitas ini konsisten dengan pola **Credential Stuffing**, di mana pelaku mencoba memasukkan kredensial yang mungkin berasal dari kebocoran data sebelumnya untuk mendapatkan akses ke akun. Tidak ada indikasi aktivitas lanjutan seperti eksploitasi atau eksekusi perintah setelah keberhasilan autentikasi. D3FEND tidak memberikan rekomendasi langsung terkait kejadian ini, namun D3-AEM dan D3-CAA dapat digunakan sebagai pendekatan untuk memantau kegagalan autentikasi dan aktivitas koneksi yang mencurigakan.

## Analisis Dampak

- **Dampak aktual:** Tidak ada bukti bahwa sistem telah dikompromikan atau data telah bocor.
- **Potensi dampak:** Jika kredensial yang digunakan valid, pelaku mungkin memiliki akses ke sistem dan dapat melakukan aktivitas lebih lanjut seperti eksploitasi atau pencurian data. Investigasi lanjutan diperlukan untuk memastikan tidak ada aktivitas ilegal yang terjadi setelah keberhasilan autentikasi.

## Rekomendasi

1. **Verifikasi kredensial:** Lakukan audit terhadap akun "haikal" untuk memastikan tidak ada aktivitas mencurigakan yang terjadi setelah keberhasilan autentikasi.
2. **Pantau aktivitas SSH:** Aktifkan monitoring lebih lanjut terhadap aktivitas SSH, termasuk log autentikasi dan perintah yang dijalankan, untuk mendeteksi aktivitas tidak sah.
3. **Implementasi D3FEND D3-AEM dan D3-CAA:** Gunakan pendekatan pemantauan kegagalan autentikasi dan analisis koneksi untuk mendeteksi aktivitas brute force atau Credential Stuffing secara lebih efektif.
