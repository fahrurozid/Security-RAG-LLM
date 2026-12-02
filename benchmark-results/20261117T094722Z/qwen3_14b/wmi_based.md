# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: Deteksi Eksekusi Proses Melalui WMI
- Kategori Insiden: Eksekusi Proses
- Tanggal & Waktu: 2026-11-17 09:18:20
- Log Source: Windows EventChannel (Event ID 4688)
- Source IP: Informasi tidak tersedia
- Destination IP: 192.168.51.146
- Destination Port: Informasi tidak tersedia
- Host / Agent: winsvrad-soclab (IP: 192.168.51.146)
- Severity: Medium
- Wazuh Rule ID: 100255
- Status Mitigasi: Informasi tidak tersedia
- MITRE Framework: T1047, T1059.003

## Analisis Insiden

Ditemukan aktivitas eksekusi proses melalui Windows Management Instrumentation (WMI) pada host **winsvrad-soclab** (IP: 192.168.51.146) pada tanggal **2026-11-17 pukul 09:18:20**. Proses **cmd.exe** dijalankan melalui perintah `echo wmic.exe /node:192.168.51.150 process call create notepad.exe`, yang diinisiasi oleh **powershell.exe**. Aktivitas ini terdeteksi melalui event log Windows (Event ID 4688) dan dianggap sebagai aktivitas mencurigakan karena penggunaan WMI untuk eksekusi proses.

Berdasarkan **MITRE ATT&CK**, aktivitas ini sesuai dengan **T1047 (Windows Management Instrumentation)**, yang menggambarkan penggunaan WMI oleh pelaku jahat untuk menjalankan perintah atau payload. Selain itu, eksekusi **cmd.exe** juga dapat dikaitkan dengan **T1059.003 (Windows Command Shell)**, yang mencakup penggunaan shell untuk menjalankan perintah. Namun, tidak ada bukti langsung bahwa aktivitas ini merupakan bagian dari serangan yang berhasil dilakukan.

Dari sisi pertahanan, **D3FEND** menyarankan pendekatan seperti **D3-ANAA (Administrative Network Activity Analysis)** dan **D3-APCA (Application Protocol Command Analysis)** untuk mendeteksi aktivitas tidak sah melalui protokol administratif dan analisis perintah pada level aplikasi.

## Analisis Dampak

- **Aktual:** Tidak ada bukti langsung bahwa sistem telah dikompromikan atau data telah terganggu.
- **Potensial:** Jika aktivitas ini dilakukan oleh pelaku jahat, dapat menjadi indikasi awal dari eksploitasi atau upaya untuk mempertahankan akses pada sistem.

## Rekomendasi

1. **Investigasi lebih lanjut** terkait aktivitas WMI dan eksekusi **cmd.exe** untuk memastikan apakah ini merupakan bagian dari serangan atau aktivitas sah.
2. **Verifikasi** apakah pengguna **Administrator** yang terlibat dalam aktivitas ini adalah pengguna yang sah dan apakah akses tersebut diberikan secara legal.
3. **Pantau** aktivitas WMI dan eksekusi perintah melalui shell secara berkala, serta pertimbangkan implementasi **D3-ANAA** dan **D3-APCA** untuk meningkatkan deteksi aktivitas tidak sah.
