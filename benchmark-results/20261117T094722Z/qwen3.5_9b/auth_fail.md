# Incident Report (IR)

## Informasi Insiden
- Nama Insiden: Gagal Otentikasi Berulang di SSH diikuti Login Sukses untuk Pengguna 'haikal'
- Kategori Insiden: Brute Force / Credential Stuffing (SSH)
- Tanggal & Waktu: 17 November 2026, pukul 08:05:35 WIB
- Log Source: journald pada host ubuntu2402-soclab
- Source IP: 192.168.51.143 (Aset: kali-soclab)
- Destination IP: 192.168.51.144 (Host Target: ubuntu2404-soclab)
- Destination Port: 22 (SSH - disimpulkan dari decoder 'sshd')
- Host / Agent: ubuntu2402-soclab (Agent ID: 001, IP: 192.168.51.144)
- Severity: High (Skor Risiko Wazuh: 65.26)
- Wazuh Rule ID: 40112
- Status Mitigasi: Belum dilakukan mitigasi otomatis dalam log ini

## Analisis Insiden
Log menunjukkan pola aktivitas di mana terdapat beberapa percobaan autentikasi gagal pada layanan SSH, yang kemudian diikuti oleh satu kali login sukses menggunakan kata sandi untuk pengguna 'haikal' dari alamat IP sumber 192.168.51.143 (host bernama *kali-soclab*). Aktivitas ini terjadi antara host target (*ubuntu2404-soclab*) dan sumber yang berada dalam jaringan internal atau semi-internal berdasarkan rentang IP privat.

Berdasarkan bukti log, aktivitas ini konsisten dengan teknik **MITRE ATT&CK T1110.004 (Credential Stuffing)**, di mana penyerang mencoba menggunakan kredensial untuk mendapatkan akses ke akun target setelah gagal beberapa kali sebelumnya. Meskipun tidak ada bukti eksplisit dalam *full_log* yang menunjukkan penggunaan daftar kata sandi otomatis atau serangan dari luar jaringan, pola "gagal-gagal-lalu-sukses" adalah indikasi kuat bahwa pengguna 'haikal' mungkin telah membagikan kredensinya (password reuse) dan salah satu pihak mencoba menggunakannya di sistem lain.

Kandidat ATT&CK lainnya seperti T1621 (Multi-Factor Authentication Request Generation) tidak relevan karena log hanya mencatat autentikasi berbasis kata sandi (`Accepted password`) tanpa indikasi mekanisme MFA yang dipicu atau gagal secara spesifik dalam pesan error tersebut. Demikian pula, teknik perpindahan lateral melalui *SSH Hijacking* (T1563.001) belum dapat dikonfirmasi karena bukti menunjukkan sesi baru yang dibuat setelah login sukses, bukan hijacking pada sesi aktif yang sudah ada.

Dari sisi pertahanan (**D3FEND**), pola ini menyoroti pentingnya **Connection Attempt Analysis** dan **Application Protocol Command Analysis**. Deteksi terhadap percobaan koneksi berulang (failed connections) sebelum berhasil adalah langkah krusial untuk mencegah akses tidak sah melalui kredensial lemah atau reused credentials.

## Analisis Dampak
- **Dampak Aktual:** Belum dapat dipastikan secara pasti apakah data sensitif telah diakses, namun akun pengguna 'haikal' pada host *ubuntu2404-soclab* (yang memiliki nilai bisnis sebagai dukungan dan sensitivitas data internal) kini dalam keadaan terautentikasi oleh entitas dari IP 192.168.51.143.
- **Potensi Dampak:** Jika pengguna 'haikal' menggunakan kata sandi yang sama di layanan lain (praktik umum), maka kredensial tersebut mungkin telah bocor sebelumnya dan digunakan untuk akses tidak sah ini, berpotensi menyebabkan pelanggaran data internal atau perpindahan lateral lebih lanjut jika host target memiliki peran krusial dalam infrastruktur.

## Rekomendasi
1. **Investigasi Kredensial Pengguna:** Segera periksa apakah pengguna 'haikal' menggunakan kata sandi yang sama di layanan lain (praktik *password reuse*) dan paksa reset password serta mengaktifkan autentikasi multi-faktor (MFA) jika tersedia untuk akun tersebut.
2. **Analisis Sumber IP:** Lakukan investigasi lebih lanjut terhadap host sumber (*kali-soclab* / 192.168.51.143). Verifikasi apakah aktivitas ini merupakan perilaku operasional yang sah atau indikasi bahwa kredensial pengguna 'haikal' telah bocor dan digunakan oleh pihak lain dari mesin tersebut.
3. **Penguatan Kontrol Akses:** Pertimbangkan untuk mengimplementasikan kebijakan *account lockout* setelah beberapa percobaan gagal berturut-turut pada layanan SSH, serta memantau log autentikasi secara real-time menggunakan teknik analisis aktivitas jaringan administratif (*Administrative Network Activity Analysis*) untuk mendeteksi pola serupa lebih cepat di masa depan.
