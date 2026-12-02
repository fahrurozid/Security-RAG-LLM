# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: Aktivitas Penghapusan Log Windows Event
- Kategori Insiden: Defense Evasion
- Tanggal & Waktu: 2026-11-17T09:17:03.826Z
- Log Source: Security Event Channel
- Source IP: Informasi tidak tersedia
- Destination IP: 192.168.51.146
- Destination Port: Informasi tidak tersedia
- Host / Agent: winsvrad-soclab (Agent ID: 003)
- Severity: CRITICAL
- Wazuh Rule ID: 100250
- Status Mitigasi: Informasi tidak tersedia
- MITRE Framework:
  - ATT&CK: T1685.005, T1059.003

## Analisis Insiden

Aktivitas yang terdeteksi adalah penggunaan perintah `wevtutil cl Security` untuk menghapus entri log Windows Event pada sistem dengan hostname winsvrad-soclab dan IP 192.168.51.146. Perintah ini dieksekusi oleh akun Administrator melalui PowerShell, yang kemudian memanggil `cmd.exe`. 

Perilaku ini konsisten dengan teknik ATT&CK T1685.005 (Clear Windows Event Logs), di mana penyerang dapat menggunakan perintah seperti `wevtutil` untuk menghapus log sistem secara manual.

## Analisis Dampak

- Aktivitas penghapusan log dapat menyembunyikan jejak aktivitas mencurigakan yang terjadi sebelumnya.
- Potensi dampak termasuk hilangnya bukti penting untuk investigasi keamanan dan audit internal.

## Rekomendasi

1. **Investigasi Lanjutan**: Selidiki lebih lanjut apakah ada aktivitas mencurigakan yang terjadi sebelum penghapusan log.
2. **Pemantauan Log**: Aktifkan pemantauan tambahan untuk mendeteksi dan mencegah upaya penghapusan log di masa depan.
3. **Verifikasi Akses**: Verifikasi akses dan aktivitas akun Administrator yang digunakan dalam perintah ini.

---

Laporan ini berfokus pada bukti yang teramati dari raw alert dan relevansi dengan kandidat ATT&CK yang diberikan. Tidak ada D3FEND yang dinilai relevan untuk kasus ini.
