# Incident Report (IR)

## Informasi Insiden
- Nama Insiden: PowerShell Execution Policy Bypass Attempt via Command Shell Redirection
- Kategori Insiden: Unauthorized Code Execution / Privilege Escalation Risk
- Tanggal & Waktu: 2026-11-17T09:18:27.921Z (UTC)
- Log Source: Windows Security Event Channel (Event ID 4688) via Wazuh Agent
- Source IP: Tidak tersedia di event
- Destination IP: 192.168.51.146
- Destination Port: N/A
- Host / Agent: winsvrad-soclab (IP: 192.168.51.146)
- Severity: Medium (Skor Risiko: 52.44)
- Wazuh Rule ID: 100256
- Status Mitigasi: Belum dilakukan mitigasi otomatis oleh sistem
- MITRE Framework: T1059.003, AN1428

## Analisis Insiden
Log keamanan mencatat kejadian pembuatan proses baru (Event ID 4688) pada host `winsvrad-soclab`. Proses induk adalah `powershell.exe` yang dijalankan oleh pengguna lokal dengan hak akses Administrator (`S-1-5-21...-500`). Perintah yang dieksekusi menggunakan teknik *command redirection* untuk menjalankan interpreter shell lain, yaitu `cmd.exe`, melalui sintaks `/c "echo powershell.exe -ExecutionPolicy Bypass ...".`

Aktivitas ini menunjukkan upaya bypass kebijakan eksekusi PowerShell (`Set-ExecutionPolicy`) dengan cara mengecho perintah ke jendela command prompt. Meskipun log mencatat status `AUDIT_SUCCESS` (proses berhasil dibuat), konteks dari rule Wazuh ("CRITICAL: PowerShell execution policy bypass detected") dan perilaku penggunaan `-Command` serta manipulasi parameter eksekusi mengindikasikan pola yang konsisten dengan teknik penyerangan untuk menjalankan skrip berbahaya tanpa batasan keamanan standar atau menyembunyikan aktivitas.

Berdasarkan retrieved knowledge, aktivitas ini dinilai **Consistent with** MITRE ATT&CK Teknik T1059.003 (Windows Command Shell) karena penyalahgunaan `cmd.exe` sebagai interpreter perintah sekunder setelah PowerShell mencoba memodifikasi kebijakan eksekusi. Selain itu, pola deteksi anomali pada waktu atau konteks pengguna administratif yang tidak wajar juga mendukung klasifikasi **Consistent with** Analytic 1428 (Deteksi ek Interpreter skrip di luar jendela waktu admin). Tidak ada bukti dalam log bahwa payload berbahaya berhasil dimuat atau dieksekusi setelah perintah `echo`, namun upaya bypass kebijakan ini tetap merupakan indikasi risiko keamanan serius.

## Analisis Dampak
- **Dampak Aktual:** Belum terjadi kompromi sistem yang terkonfirmasi, tidak ada file malware yang tercatat di disk berdasarkan data event saat ini, dan layanan sistem berjalan normal (hanya proses sementara).
- **Potensi Dampak:** Jika perintah bypass berhasil dilanjutkan dengan payload malisius berikutnya, penyerang dapat memperoleh eksekusi kode tak terbatas pada host Administrator, menghindari kontrol keamanan PowerShell Group Policy, serta berpotensi melakukan pencurian kredensial atau instalasi *backdoor*.

## Rekomendasi
1. **Investigasi Lanjutan:** Periksa proses anak (`cmd.exe`) yang baru dibuat (PID 0x2578) untuk memastikan tidak ada payload tambahan yang dieksekusi segera setelah perintah `echo`. Analisis log aplikasi dan file system pada host tersebut di sekitar waktu kejadian.
2. **Verifikasi Kebijakan Keamanan:** Pastikan kebijakan eksekusi PowerShell (`Set-ExecutionPolicy`) dikonfigurasi kembali ke tingkat aman (misalnya, *Restricted* atau *AllSigned*) untuk mencegah bypass serupa di masa depan.
3. **Pemantauan dan Isolasi Sementara:** Tingkatkan pemantauan pada host `winsvrad-soclab` terhadap aktivitas proses Administrator yang mencurigakan. Jika ditemukan indikasi persistensi atau payload berbahaya, pertimbangkan isolasi sementara jaringan sesuai prinsip D3FEND (Containment).
