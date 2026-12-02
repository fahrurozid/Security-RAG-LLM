# Incident Report (IR)

## Informasi Insiden
- Nama Insiden: Modifikasi Konfigurasi Firewall Windows untuk Menonaktifkan Perlindungan Jaringan
- Kategori Insiden: Defense Evasion / Network Security Compromise Attempt
- Tanggal & Waktu: 2026-11-17T09:17:54.120Z (Waktu deteksi alert)
- Log Source: Windows EventChannel (Security Channel, Event ID 4688)
- Source IP: Tidak tersedia di event
- Destination IP: 192.168.51.146
- Destination Port: N/A
- Host / Agent: winsvrad-soclab (IP: 192.168.51.146)
- Severity: Medium (Skor Risiko: 52.44, Level Alert Wazuh: CRITICAL/15)
- Wazuh Rule ID: 100251
- Status Mitigasi: Belum dilakukan mitigasi otomatis oleh sistem
- MITRE Framework: T1686.003 (Windows Host Firewall)

## Analisis Insiden
Berdasarkan data log Windows Event Channel, terdeteksi proses baru `cmd.exe` yang dibuat oleh akun lokal Administrator pada host `winsvrad-soclab`. Perintah yang dieksekusi adalah `"C:\\Windows\\system32\\cmd.exe" /c "echo netsh.exe advfirewall set allprofiles state off"`, yang bertujuan untuk menonaktifkan firewall Windows di semua profil jaringan. Aktivitas ini didukung oleh bukti proses penciptaan (Event ID 4688) dan string perintah eksplisit dalam log.

Aktivitas ini konsisten dengan teknik MITRE ATT&CK **T1686.003 (Windows Host Firewall)**, yang menggambarkan upaya penyerang untuk menonaktifkan atau memodifikasi firewall host guna menghindari kontrol pembatasan penggunaan jaringan, seperti membuka akses ke layanan jarak jauh atau memungkinkan lalu lintas Command & Control. Meskipun tidak ada bukti langsung mengenai apakah perubahan konfigurasi tersebut benar-benar diterapkan secara permanen dalam log ini (karena hanya mencatat pembuatan proses), perintah yang dijalankan menunjukkan niat jelas untuk melakukan *defense evasion* dengan menonaktifkan lapisan pertahanan jaringan dasar.

Tidak ditemukan indikasi penggunaan teknik lain seperti pembersihan log (`T1685`) atau modifikasi kebijakan audit pada event data yang tersedia, sehingga fokus analisis tetap pada upaya manipulasi firewall tersebut.

## Analisis Dampak
- **Dampak Aktual:** Belum dapat dipastikan secara definitif karena alert hanya mencatat eksekusi perintah untuk menonaktifkan firewall, bukan status konfigurasi akhir setelah perubahan diterapkan. Namun, jika perintah berhasil dieksekusi hingga selesai, sistem akan kehilangan kemampuan memblokir lalu lintas jaringan yang tidak diinginkan pada saat itu juga.
- **Potensi Dampak:** Jika firewall benar-benar dimatikan atau dikonfigur ulang untuk mengizinkan semua trafik (seperti `state off`), host rentan terhadap serangan lateral dari jaringan internal lain, akses remote tak terotorisasi, dan komunikasi dengan server Command & Control musuh tanpa deteksi oleh mekanisme pemblokiran bawaan.

## Rekomendasi
1. **Verifikasi Status Firewall:** Segera periksa konfigurasi aktual firewall Windows pada host `winsvrad-soclab` menggunakan perintah `netsh advfirewall show allprofiles state`. Jika statusnya "OFF", segera aktifkan kembali profil yang sesuai (Public/Private/Domain) melalui GUI atau CLI (`netsh advfirewall set allprofiles state on`).
2. **Investigasi Sumber Perintah:** Lakukan investigasi lebih lanjut untuk mengidentifikasi siapa pengguna Administrator yang menjalankan perintah tersebut dan apakah ini tindakan sah dari administrator sistem atau aktivitas tak berotorisasi. Periksa sesi PowerShell sebelumnya jika tersedia dalam log lain.
3. **Peningkatan Pemantauan & Isolasi Sementara:** Tingkatkan pemantauan pada host terkait hingga status firewall diverifikasi aman. Jika ditemukan indikasi kompromi akun Administrator, pertimbangkan untuk mengisolasi host dari jaringan sementara sambil melakukan rotasi kredensial dan audit akses administratif lainnya sesuai prinsip D3FEND (Monitoring).
