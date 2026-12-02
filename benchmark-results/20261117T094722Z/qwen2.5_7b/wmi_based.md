# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: WMI-based Process Creation
- Kategori Insiden: Komunikasi Anomali
- Tanggal & Waktu: 2026-11-17T09:18:20.513426500Z
- Log Source: Security Event
- Source IP: Tidak tersedia di event
- Destination IP: 192.168.51.146
- Destination Port: Tidak tersedia dalam log
- Host / Agent: winsvrad-soclab (IP: 192.168.51.146)
- Severity: Medium
- Wazuh Rule ID: 100255
- Status Mitigasi: Belum diterapkan
- MITRE Framework:
  - T1047: Windows Management Instrumentation
  - T1546.003: Windows Management Instrumentation Event Subscription

## Analisis Insiden

Aktivitas yang terdeteksi adalah penciptaan proses baru melalui WMI (Windows Management Instrumentation) dengan perintah `wmic.exe /node:192.168.51.150 process call create notepad.exe`. Perintah ini menunjukkan potensi penggunaan WMI untuk menjalankan komando yang tidak sah.

Dalam konteks MITRE ATT&CK, aktivitas ini sesuai dengan T1047 (Windows Management Instrumentation) dan T1546.003 (Windows Management Instrumentation Event Subscription). Perintah `wmic.exe` digunakan untuk menjalankan notepad.exe pada host lain (192.168.51.150), yang menunjukkan kemungkinan serangan lateral movement.

## Analisis Dampak

- Aktual: Tidak ada bukti kompromisi sistem atau kehilangan data.
- Potensi: Jika perintah tersebut berhasil dieksekusi, dapat menyebabkan penyebaran malware atau aktivitas yang tidak sah di host lain (192.168.51.150).

Investigasi lanjutan diperlukan untuk memastikan apakah perintah tersebut berhasil dieksekusi dan mengidentifikasi potensi dampak.

## Rekomendasi

1. **Investigasi Lanjutan**: Verifikasi apakah perintah `wmic.exe` berhasil dieksekusi pada host 192.168.51.150.
2. **Pemantauan Jaringan**: Monitor komunikasi antara winsvrad-soclab dan 192.168.51.150 untuk deteksi dini aktivitas mencurigakan.
3. **Pengujian Mitigasi**: Implementasikan mitigasi seperti firewall rule atau WMI restrictions untuk menghentikan eksploitasi WMI.

Jika perintah tersebut berhasil dieksekusi, langkah-langkah tambahan mungkin termasuk isolasi host yang terkena dan peninjauan ulang kebijakan keamanan.
