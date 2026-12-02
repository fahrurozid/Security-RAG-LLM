# Incident Report (IR)

## Informasi Insiden

- Nama Insiden: Potensi Eksekusi Malware Akses Jarak Jauh
- Kategori Insiden: Eksekusi Malware
- Tanggal & Waktu: 2026-11-12 03:47:17
- Log Source: Windows EventChannel (Event ID 4688)
- Source IP: Tidak tersedia
- Destination IP: 192.168.51.146
- Destination Port: Tidak tersedia
- Host / Agent: winsvrad-soclab (IP: 192.168.51.146)
- Severity: Tinggi
- Wazuh Rule ID: 100242
- Status Mitigasi: Tidak dilakukan
- MITRE Framework: T1059.003 (Windows Command Shell)

## Analisis Insiden

Dalam insiden ini, terdeteksi eksekusi proses `cmd.exe` dengan perintah `echo rundll32.exe suspicious.dll,PlugXPayload` yang diinisiasi oleh proses `powershell.exe`. Aktivitas ini terjadi pada host `winsvrad-soclab` dengan IP `192.168.51.146`. Berdasarkan informasi dari log Windows Event ID 4688, proses baru dibuat dengan hak akses penuh (Token Elevation Type 1), yang menunjukkan kemungkinan eksekusi dengan privilage administrator. 

Berdasarkan referensi ATT&CK T1059.003, aktivitas ini konsisten dengan penggunaan Windows Command Shell untuk eksekusi perintah, yang sering digunakan oleh pelaku jahat untuk menjalankan payload atau komponen malware. Meskipun tidak ada bukti langsung bahwa `suspicious.dll` adalah malware, perintah `rundll32.exe` dengan parameter `PlugXPayload` menunjukkan aktivitas mencurigakan yang perlu diteliti lebih lanjut.

Tidak ada referensi D3FEND yang relevan dengan aktivitas ini.

## Analisis Dampak

- **Dampak aktual:** Tidak ada bukti langsung bahwa sistem telah dikompromikan atau data telah terancam.
- **Potensi dampak:** Jika `suspicious.dll` adalah malware, aktivitas ini dapat menjadi pintu masuk untuk eksploitasi lebih lanjut, seperti eksekusi payload jarak jauh atau pemanfaatan kerentanan.

## Rekomendasi

1. Lakukan investigasi lebih lanjut untuk memverifikasi apakah `suspicious.dll` adalah file yang tidak sah atau berisi payload jahat.
2. Periksa log sistem dan proses lain yang terkait dengan `powershell.exe` dan `cmd.exe` untuk mencari indikasi aktivitas mencurigakan lainnya.
3. Pertimbangkan penerapan kebijakan executable allowlisting (D3-EAL) untuk membatasi eksekusi file yang tidak dikenal dan meningkatkan deteksi terhadap aktivitas mencurigakan.
