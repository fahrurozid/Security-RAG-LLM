# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: Multiple Authentication Failures Followed by Success
- Kategori Insiden: Unauthorized Access Attempt
- Tanggal & Waktu: 2026-11-17T08:05:35.665Z
- Log Source: journald
- Source IP: 192.168.51.143
- Destination IP: 192.168.51.144
- Destination Port: Not specified in the alert (inferred as SSH port 22)
- Host / Agent: ubuntu2402-soclab (192.168.51.144)
- Severity: High (Wazuh Level 12)
- Wazuh Rule ID: 40112
- Status Mitigasi: Not specified in the alert
- MITRE Framework:
  - T1621: Multi-Factor Authentication Request Generation
  - T1110.004: Credential Stuffing

## Analisis Insiden

Aktivitas yang terdeteksi meliputi beberapa percobaan otentikasi gagal diikuti oleh sukses, dengan IP sumber 192.168.51.143 dan IP tujuan 192.168.51.144 (host yang diserang). Berdasarkan MITRE ATT&CK, aktivitas ini dapat dilihat sebagai upaya untuk mengakses akun dengan menggunakan serangan Credential Stuffing (T1110.004) dan Multi-Factor Authentication Request Generation (T1621).

## Analisis Dampak

- Aktual: Tidak ada bukti kompromisi sistem, kehilangan data, atau gangguan layanan.
- Potensi: Risiko potensial terjadi jika serangan berhasil mengakses akun.

## Rekomendasi

1. **Investigasi dan Pengumpulan Bukti**: Lakukan investigasi lanjutan untuk memverifikasi apakah ada aktivitas mencurigakan lainnya dari IP sumber 192.168.51.143.
2. **Verifikasi Aktivitas Mencurigakan**: Verifikasi apakah akun "haikal" telah digunakan secara tidak sah atau tidak normal.
3. **Pembatasan Akses**: Jika ditemukan indikasi mencurigakan, batasi akses dari IP sumber tersebut.

## Notes

- MITRE ATT&CK dan D3FEND digunakan sebagai konteks analisis, bukan bukti keberhasilan serangan.
- Investigasi lanjutan diperlukan untuk memastikan tidak ada kompromisi sistem.
