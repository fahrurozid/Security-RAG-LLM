# Incident Report (IR)

## Informasi Insiden
- Nama Insiden: Upaya Eksekusi Payload Malware Melalui PowerShell dan Cmd.exe pada Host winsvrad-soclab
- Kategori Insiden: Execution, Defense Evasion, Remote Access Attempt
- Tanggal & Waktu: 2026-11-12T03:47:17.516466800Z
- Log Source: Microsoft-Windows-Security-Auditing (Event Channel)
- Source IP: Tidak tersedia di event
- Destination IP: 192.168.51.146
- Destination Port: N/A
- Host / Agent: winsvrad-soclab (IP: 192.168.51.146)
- Severity: High (Skor Risiko 64.98, Level Alert Wazuh 15/Critical)
- Wazuh Rule ID: 100242
- Status Mitigasi: Belum dilakukan mitigasi otomatis atau isolasi berdasarkan data alert saat ini.
- MITRE Framework: T1059.003 (Windows Command Shell), T1218.002 (Control Panel)

## Analisis Insiden
Alert mendeteksi proses baru `cmd.exe` yang dibuat oleh akun Administrator pada host `winsvrad-soclab`. Bukti utama terdapat dalam field command line event log, yaitu perintah: `"C:\\Windows\\system32\\cmd.exe" /c "echo rundll32.exe suspicious.dll,PlugXPayload"`. Aktivitas ini menunjukkan upaya eksekusi payload yang mencurigakan menggunakan fungsi `rundll32.exe` untuk memuat file DLL bernama `suspicious.dll`, dengan argumen parameter `"PlugXPayload"` yang sering dikaitkan dengan teknik eksploitasi atau instalasi malware jarak jauh.

Berdasarkan retrieved knowledge, aktivitas ini konsisten dengan MITRE ATT&CK Teknik **T1059.003 (Windows Command Shell)**, di mana penyerang memanfaatkan shell Windows untuk menjalankan perintah berbahaya dan memuat payload. Selain itu, adanya referensi ke `rundll32.exe` yang sering digunakan sebagai mekanisme eksekusi dapat dikaitkan dengan pola umum dalam teknik **T1218.002 (Control Panel)** atau penggunaan DLL secara tidak sah, meskipun bukti spesifik mengenai registrasi CPL file belum terlihat pada log ini; namun konteks "suspicious.dll" mendukung interpretasi bahwa ada upaya manipulasi pemanggilan fungsi DLL yang berbahaya.

Dari sisi pertahanan, aktivitas ini mencerminkan potensi kegagalan dalam **D3-EAL (Executable Allowlisting)**, di mana sistem gagal memverifikasi integritas atau tanda tangan digital file `suspicious.dll` sebelum dieksekusi oleh proses administratif. Selain itu, penggunaan akun Administrator untuk menjalankan perintah yang mengarah ke payload mencurigakan juga menyoroti risiko terkait manajemen akses dan prinsip least privilege yang mungkin belum diterapkan secara ketat.

## Analisis Dampak
- **Dampak Aktual:** Belum dapat dipastikan apakah malware berhasil terinstal atau sistem telah dikompromikan sepenuhnya karena alert hanya mencatat upaya eksekusi (attempted execution) tanpa bukti koneksi keluaran ke C2 server atau perubahan konfigurasi sistem permanen pada log yang tersedia.
- **Potensi Dampak:** Jika payload `PlugXPayload` berhasil dieksekusi, host ini berisiko mengalami instalasi malware jarak jauh, pencurian kredensial melalui mekanisme lateral movement, atau penggunaan sistem sebagai titik awal serangan lanjutan (persistence) ke jaringan lain.

## Rekomendasi
1. **Isolasi Host Segera:** Lakukan isolasi jaringan pada host `winsvrad-soclab` untuk mencegah penyebaran potensi payload yang mungkin sudah berjalan di latar belakang sebelum proses investigasi mendalam selesai.
2. **Investigasi File DLL dan Proses Terkait:** Periksa integritas file `suspicious.dll` dan proses `rundll32.exe` terkait menggunakan alat forensik, bandingkan dengan baseline hash yang valid, dan hapus jika terkonfirmasi sebagai malware atau file palsu.
3. **Review Kebijakan Eksekusi Administratif:** Tinjau log audit untuk memastikan tidak ada aktivitas serupa lainnya oleh akun Administrator dalam periode waktu dekat, serta pertimbangkan penerapan allowlisting eksekutif (D3-EAL) pada sistem Windows untuk memblokir pemanggilan DLL yang belum diverifikasi secara digital.
