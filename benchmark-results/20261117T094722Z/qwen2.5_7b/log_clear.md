# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: Clear Windows Event Logs Attempt
- Kategori Insiden: Defense Evasion
- Tanggal & Waktu: 2026-11-17T09:17:03.826956200Z
- Log Source: Security Event Channel
- Source IP: Tidak tersedia di event
- Destination IP: 192.168.51.146
- Destination Port: Tidak tersedia dalam log
- Host / Agent: winsvrad-soclab (IP: 192.168.51.146)
- Severity: Medium
- Wazuh Rule ID: 100250
- Status Mitigasi: Belum diterapkan
- MITRE Framework:
  - T1685.005 (Clear Windows Event Logs)

## Analisis Insiden

Aktivitas yang terdeteksi adalah adanya usaha untuk membersihkan log event Windows melalui eksekusi perintah `wevtutil.exe cl Security` dari proses baru yang dibuat oleh akun Administrator. Perintah ini dijalankan dalam konteks token penuh (tokenElevationType: 1), menunjukkan bahwa pengguna memiliki hak administrator.

Berdasarkan MITRE ATT&CK, aktivitas ini sesuai dengan teknik T1685.005 yang menggambarkan upaya untuk membersihkan log event Windows untuk menyembunyikan tanda-tanda intrusi.

## Analisis Dampak

- Aktual: Tidak ada bukti bahwa log event telah benar-benar dihapus.
- Potensi: Jika log event berhasil dihapus, dapat mengurangi kemampuan deteksi dan analisis aktivitas mencurigakan di masa depan.

## Rekomendasi

1. **Investigasi Lanjutan**: Verifikasi apakah log event benar-benar telah dihapus.
2. **Pemantauan Jangka Panjang**: Terus memantau log event dan aktivitas sistem untuk deteksi dini potensi intrusi.
3. **Mitigasi**: Pastikan bahwa hak akses dan izin pengguna sesuai dengan kebijakan keamanan yang ditetapkan, termasuk penggunaan UAC (User Account Control) secara efektif.

## Catatan
Informasi geolokasi dan data reputasi penyerang belum tersedia.
