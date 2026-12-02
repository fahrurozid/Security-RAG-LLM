# Incident Report (IR)

## Informasi Insiden
- Nama Insiden: Deteksi Eksekusi Proses Melalui WMI Menggunakan PowerShell dan CMD
- Kategori Insiden: Execution / Command and Scripting Interpreter
- Tanggal & Waktu: 2026-11-17T09:18:23.210Z
- Log Source: EventChannel (Windows Security)
- Source IP: Tidak tersedia di event
- Destination IP: 192.168.51.146 (Host yang dilayani/diakses lokal)
- Destination Port: N/A (Lokal/Intra-host execution via WMI service)
- Host / Agent: winsvrad-soclab (IP: 192.168.51.146)
- Severity: Medium (Skor Risiko 52.44, Level Alert Critical dari Rule Wazuh)
- Wazuh Rule ID: 100255
- Status Mitigasi: Belum dilakukan mitigasi otomatis oleh sistem

## Analisis Insiden
Alert ini mendeteksi kejadian pembuatan proses baru pada host `winsvrad-soclab` yang dipicu oleh akun lokal Administrator. Bukti dari log Windows Event ID 4688 menunjukkan bahwa proses pencipta (`Creator Process`) adalah PowerShell, sedangkan proses target (`New Process`) adalah `cmd.exe`. Perintah baris yang dieksekusi tercatat sebagai: `"C:\\Windows\\system32\\cmd.exe" /c "echo wmic.exe /node:192.168.51.150 process call create notepad.exe"`.

Aktivitas ini menunjukkan penggunaan fitur Windows Management Instrumentation (WMI) untuk menjalankan perintah dari jarak jauh ke IP `192.168.51.150` guna membuka aplikasi Notepad (`notepad.exe`). Meskipun WMI adalah mekanisme manajemen yang sah, penggunaannya dalam konteks eksekusi proses melalui PowerShell dan CMD sering kali dikaitkan dengan teknik penyerangan seperti **MITRE ATT&CK T1047 (Windows Management Instrumentation)** untuk eksekusi payload atau **T1059.003 (Windows Command Shell)**. Namun, perlu dicatat bahwa perintah yang dieksekusi (`echo ...`) hanya mencetak string ke output WMI dan belum tentu melakukan eksekusi kode berbahaya secara langsung; ini bisa merupakan aktivitas legimitas manajemen sistem, simulasi serangan, atau tahap awal investigasi oleh tim Purple Team. Tidak ada bukti dalam log saat ini mengenai penciptaan filter event (persistence) atau koneksi jaringan keluar yang anomalous selain instruksi WMI itu sendiri.

## Analisis Dampak
- **Dampak Aktual:** Belum terjadi dampak negatif terkonfirmasi seperti kehilangan data, gangguan layanan, atau kompromi sistem berdasarkan bukti log tunggal ini. Aktivitas terbatas pada eksekusi perintah lokal untuk memanggil proses remote via WMI.
- **Potensi Dampak:** Jika akun Administrator yang digunakan dikompromikan oleh penyerang asli, teknik serupa dapat dieksploitasi untuk menjalankan payload berbahaya (malware), menghapus file shadow copy, atau melakukan lateral movement ke host lain (`192.168.51.150`) dengan memanfaatkan WMI sebagai vektor eksekusi jarak jauh.

## Rekomendasi
- **Verifikasi Konteks:** Cek apakah perintah `wmic.exe /node:192.168.51.150 process call create notepad.exe` adalah bagian dari tugas manajemen rutin atau aktivitas mencurigakan yang memerlukan investigasi lebih lanjut terhadap host tujuan (`192.168.51.150`).
- **Pembatasan WMI:** Pertimbangkan untuk membatasi penggunaan `wmic.exe` dan menonaktifkan layanan WMI jika tidak diperlukan, serta menerapkan prinsip least privilege pada akun Administrator yang digunakan dalam skenario ini (mengacu pada konsep pertahanan D3FEND seperti *Application Protocol Command Analysis*).
- **Pemantauan Lanjutan:** Pantau aktivitas proses anak dari PowerShell dan CMD untuk mendeteksi pola eksekusi perintah yang mencurigakan atau upaya instalasi persistence melalui WMI Event Subscription.
