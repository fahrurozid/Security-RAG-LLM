# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: **Disable Windows Firewall via netsh**
- Kategori Insiden: **Defense Evasion / Configuration Modification**
- Tanggal & Waktu: 2026‑11‑17T09:17:50.997758Z
- Log Source: EventChannel (Windows Security event log)
- Source IP: Informasi tidak tersedia
- Destination IP: 192.168.51.146
- Destination Port: Informasi tidak tersedia
- Host / Agent: winsvrad-soclab
- Severity: 15
- Wazuh Rule ID: 100251
- Status Mitigasi: Informasi tidak tersedia
- MITRE Framework:
  - T1686.003 – Windows Host Firewall

## Analisis Insiden

Pada tanggal 17 November 2026, event Security ID 4688 menunjukkan pembuatan proses `cmd.exe` oleh `powershell.exe`. Perintah yang dijalankan adalah  
```
"C:\Windows\system32\cmd.exe" /c "echo netsh.exe advfirewall set allprofiles state off"
```  
Perintah ini menonaktifkan semua profil firewall Windows pada host `winsvrad-soclab`. Aktivitas ini secara eksplisit mencerminkan teknik ATT&CK **T1686.003 – Windows Host Firewall**, yang digunakan untuk melewati kontrol jaringan dan meningkatkan akses ke layanan remote.

Tidak ada bukti dalam log tentang pembersihan atau modifikasi event log, sehingga kandidat T1685.* tidak relevan. Karena perintah dijalankan dengan hak administrator (`Administrator`), aktivitas ini dapat dianggap mencurigakan; namun belum ada indikasi eksploitasi lebih lanjut atau data yang dicuri.

## Analisis Dampak

- **Dampak aktual**: Firewall host dinonaktifkan, membuka semua port dan protokol ke jaringan.  
- **Potensi dampak**: Meningkatkan risiko akses tidak sah, memungkinkan lalu lintas command‑and‑control, serta memudahkan lateral movement jika ada kerentanan lain.

Investigasi lanjutan diperlukan untuk menentukan apakah tindakan ini sah atau bagian dari serangan.

## Rekomendasi

1. **Verifikasi otorisasi**: Tinjau sesi login dan hak akses pengguna `Administrator` yang menjalankan perintah tersebut; pastikan tidak ada aktivitas tidak sah sebelumnya.
2. **Pulihkan konfigurasi firewall**: Aktifkan kembali semua profil (`netsh advfirewall set allprofiles state on`) atau kembalikan ke pengaturan default, lalu audit perubahan konfigurasi.
3. **Pantau perubahan keamanan**: Implementasikan monitoring analitik (misalnya Analytic 0406) untuk mendeteksi eksekusi `netsh` atau perintah serupa di masa depan dan lakukan korelasi dengan aktivitas jaringan yang tidak biasa.

---
