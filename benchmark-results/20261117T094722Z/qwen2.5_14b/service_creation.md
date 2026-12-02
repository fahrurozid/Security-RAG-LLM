# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: Deteksi Pembuatan Layanan Windows yang Mencurigakan
- Kategori Insiden: Suspicious Service Creation
- Tanggal & Waktu: 2026-11-17T09:14:58.920Z
- Log Source: Security Event Channel
- Source IP: Informasi tidak tersedia
- Destination IP: 192.168.51.146
- Destination Port: Informasi tidak tersedia
- Host / Agent: winsvrad-soclab (Agent ID: 003)
- Severity: CRITICAL
- Wazuh Rule ID: 100249
- Status Mitigasi: Informasi tidak tersedia
- MITRE Framework:
  - ATT&CK: T1543.003, T1059.003

## Analisis Insiden

Deteksi raw alert menunjukkan bahwa sebuah layanan Windows baru telah dibuat dengan jalur eksekusi yang tidak biasa menggunakan `cmd.exe`. Aktivitas ini terdeteksi melalui event log Security (event ID 4688) di mana pengguna Administrator menjalankan perintah `sc.exe create TestService binPath= C:\Windows\System32\notepad.exe` melalui PowerShell. Perintah tersebut menciptakan layanan baru dengan nama "TestService" yang mengarah ke jalur eksekusi notepad.exe.

Berdasarkan retrieved knowledge, perilaku ini konsisten dengan teknik ATT&CK T1543.003 (Windows Service) dan T1059.003 (Windows Command Shell). Teknik T1543.003 melibatkan pembuatan atau modifikasi layanan Windows untuk menjalankan payload jahat secara berulang-ulang, sementara teknik T1059.003 melibatkan penggunaan shell Windows (cmd.exe) untuk eksekusi perintah.

## Analisis Dampak

- Aktivitas mencurigakan ini dapat menunjukkan upaya untuk memasang layanan yang berpotensi jahat di sistem, yang bisa digunakan oleh pelaku untuk menjalankan payload secara otomatis setiap kali sistem dimulai.
- Potensi dampak meliputi peningkatan risiko akses tidak sah atau eksploitasi sistem jika layanan tersebut berhasil dieksekusi dan mengandung kode jahat.

## Rekomendasi

1. **Investigasi Lanjutan**: Verifikasi apakah layanan "TestService" masih ada di sistem dan memeriksa isi dari file `notepad.exe` yang disebutkan dalam perintah tersebut.
2. **Pembatasan Akses**: Batasi akses pengguna Administrator untuk menjalankan perintah pembuatan layanan melalui PowerShell atau cmd.exe, kecuali diperlukan secara khusus.
3. **Monitoring Lanjutan**: Pasang alat monitoring tambahan untuk mendeteksi dan mencegah aktivitas serupa di masa depan.

## Catatan Tambahan

Referensi D3FEND yang relevan mencakup kontrol sistem konfigurasi (D3-SCP) untuk membatasi modifikasi sistem hanya kepada pengguna atau grup tertentu, serta data inventorying (D3-DI) untuk melacak dan merekam perubahan pada layanan Windows.
