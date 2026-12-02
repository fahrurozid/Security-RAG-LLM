# Incident Report (IR)

## Informasi Insiden
- Nama Insiden: Pembersihan Log Event Windows oleh Administrator Lokal
- Kategori Insiden: Defense Evasion / Log Clearing
- Tanggal & Waktu: 2026-11-17T09:17:03.826Z (UTC)
- Log Source: Microsoft-Windows-Security-Auditing (Event ID 4688) via Wazuh Agent
- Source IP: Tidak tersedia di event log
- Destination IP: N/A (Aktivitas lokal pada host target)
- Destination Port: N/A
- Host / Agent: winsvrad-soclab (192.168.51.146)
- Severity: Medium (Skor Risiko 52.44 berdasarkan Wazuh)
- Wazuh Rule ID: 100250
- Status Mitigasi: Belum dilakukan mitigasi otomatis oleh sistem
- MITRE Framework: T1685.005, T1059.003

## Analisis Insiden
Alert ini mendeteksi aktivitas pembuatan proses baru (`cmd.exe`) yang dijalankan dengan hak akses Administrator pada host `winsvrad-soclab`. Perintah spesifik yang dieksekusi adalah `"C:\\Windows\\system32\\cmd.exe" /c "echo wevtutil.exe cl Security"`, yang bertujuan untuk menghapus log event keamanan Windows. Aktivitas ini didukung oleh bukti langsung dari field `full_log` dan `commandLine`. Berdasarkan konteks MITRE ATT&CK, perilaku ini konsisten dengan teknik **Clear Windows Event Logs (T1685.005)** di mana penyerang atau administrator mencoba menghilangkan jejak aktivitas intrusi. Penggunaan shell command (`cmd.exe`) juga selaras dengan teknik **Windows Command Shell (T1059.003)**. Meskipun dilakukan oleh akun Administrator lokal, tindakan pembersihan log secara eksplisit dikategorikan sebagai upaya *Defense Evasion* untuk menyembunyikan bukti audit keamanan.

## Analisis Dampak
- **Dampak Aktual**: Log event keamanan (`Security.evtx`) pada host `winsvrad-soclab` telah dihapus atau ditandai untuk penghapusan, yang mengurangi kemampuan sistem dalam merekam dan melaporkan aktivitas mencurigakan ke masa depan secara real-time.
- **Potensi Dampak**: Hilangnya data log historis dapat menghambat investigasi forensik jika terjadi insiden keamanan lain setelah waktu kejadian ini, serta menyulitkan deteksi serangan lanjutan (lateral movement atau exfiltration) yang mungkin telah dilakukan sebelumnya sebelum log dibersihkan.

## Rekomendasi
1. **Verifikasi Niat**: Segera hubungi administrator sistem untuk memverifikasi apakah perintah pembersihan log tersebut adalah tindakan rutin pemeliharaan atau aktivitas mencurigakan oleh pihak tidak berwenang. Periksa siapa saja pengguna Administrator di lingkungan ini.
2. **Investigasi Forensik**: Lakukan pemeriksaan pada file `.evtx` yang tersimpan (jika belum terhapus sepenuhnya) dan periksa proses induk (`powershell.exe`) untuk memahami konteks eksekusi perintah tersebut sebelum log dibersihkan.
3. **Peningkatan Pemantauan & Konfigurasi Log**: Pertimbangkan mengaktifkan *Advanced Audit Policy Configuration* atau menggunakan solusi SIEM yang menyimpan salinan log di lokasi terpisah (off-host) agar pembersihan log lokal tidak menghilangkan seluruh jejak audit.
