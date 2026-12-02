# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: Deteksi Eksekusi Perintah `whoami.exe /all` oleh Pengguna Administrator
- Kategori Insiden: Aktivitas Sistem
- Tanggal & Waktu: 2026-11-17 09:18:04
- Log Source: Windows EventChannel (Event ID 4688)
- Source IP: Informasi tidak tersedia
- Destination IP: 192.168.51.146
- Destination Port: Informasi tidak tersedia
- Host / Agent: winsvrad-soclab (IP: 192.168.51.146)
- Severity: Medium (Skor: 52.44)
- Wazuh Rule ID: 100253
- Status Mitigasi: Informasi tidak tersedia
- MITRE Framework: T1059.003 – Windows Command Shell

## Analisis Insiden

Aktivitas yang terdeteksi adalah eksekusi perintah `whoami.exe /all` melalui `cmd.exe`, yang dilakukan oleh pengguna Administrator dengan SID `S-1-5-21-3326597737-97339600-294756386-500` pada host `winsvrad-soclab`. Perintah ini dilakukan melalui PowerShell (`powershell.exe`) dan dilaporkan sebagai keberhasilan audit (`AUDIT_SUCCESS`). Berdasarkan informasi dari raw alert, tidak terdapat indikasi aktivitas mencurigakan seperti penghapusan log atau eksploitasi kerentanan, tetapi perintah `whoami.exe /all` dapat digunakan untuk mengumpulkan informasi tentang identitas dan privasi pengguna, yang sesuai dengan teknik MITRE ATT&CK T1059.003 (Windows Command Shell). Tidak ada indikasi aktivitas yang mencurigakan atau indikasi serangan yang terkonfirmasi.

## Analisis Dampak

- Aktual: Tidak ada dampak aktual yang terdeteksi dari aktivitas ini.
- Potensi: Jika perintah ini dilakukan sebagai bagian dari proses enumerasi lebih lanjut, dapat menjadi indikasi awal dari aktivitas pencarian informasi atau pengumpulan data untuk serangan lebih lanjut.

## Rekomendasi

1. Lakukan investigasi lebih lanjut untuk memverifikasi apakah perintah `whoami.exe /all` dilakukan sebagai bagian dari aktivitas normal atau sebagai bagian dari proses enumerasi yang mencurigakan.
2. Pemantauan aktivitas pengguna Administrator pada host `winsvrad-soclab` untuk memastikan tidak ada aktivitas tidak sah.
3. Pertimbangkan penerapan kebijakan pembatasan eksekusi perintah `whoami.exe` atau penggunaan PowerShell yang tidak diizinkan, terutama jika tidak diperlukan untuk operasi bisnis.
