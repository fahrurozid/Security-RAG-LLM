# Incident Report (IR)

## Informasi Insiden

- **Nama Insiden:** Multiple Authentication Attempts dengan Login SSH Berhasil  
- **Kategori Insiden:** Brute‑Force / Credential Stuffing  
- **Tanggal & Waktu:** 17 Nov 2026 08:05:35 UTC  
- **Log Source:** sshd (journald)  
- **Source IP:** 192.168.51.143  
- **Destination IP:** 192.168.51.144  
- **Destination Port:** SSH (port 22)  
- **Host / Agent:** ubuntu2402‑soclab (IP 192.168.51.144)  
- **Severity:** 12 (Wazuh Level)  
- **Wazuh Rule ID:** 40112  
- **Status Mitigasi:** Informasi tidak tersedia  
- **MITRE Framework:** T1110.004 – Credential Stuffing  

## Analisis Insiden

Log menunjukkan bahwa pada 17 Nov 2026 jam 08:05:35, host `ubuntu2402-soclab` menerima login SSH yang berhasil untuk user `haikal` dari IP sumber `192.168.51.143`. Rule Wazuh 40112 menandai pola “Multiple authentication failures followed by a success”, sehingga dapat disimpulkan bahwa sebelum login berhasil terjadi serangkaian percobaan otentikasi gagal. Pola ini konsisten dengan teknik MITRE ATT&CK **T1110.004 Credential Stuffing**, di mana penyerang menggunakan kredensial yang diperoleh dari kebocoran data untuk mencoba masuk ke akun target melalui layanan SSH.

Tidak ada bukti dalam log tentang penggunaan MFA atau hijacking sesi SSH, sehingga teknik T1621 (Multi‑Factor Authentication Request Generation) dan T1563.001 (SSH Hijacking) tidak dapat dianggap relevan pada saat ini.

Defensive techniques D3FEND yang terkait dengan T1110.004—seperti **D3-AEM** (Application Exception Monitoring), **D3-ANAA** (Administrative Network Activity Analysis), **D3-APCA** (Application Protocol Command Analysis), dan **D3-CAA** (Connection Attempt Analysis)—menunjukkan bahwa organisasi dapat memperkuat deteksi terhadap percobaan otentikasi berulang.

## Analisis Dampak

1. **Dampak Aktual:** Saat ini tidak ada bukti eksploitasi lebih lanjut; login berhasil hanya menunjukkan akses ke akun `haikal`.  
2. **Potensi Dampak:** Jika kredensial tersebut telah dicuri atau digunakan oleh pihak tak sah, risiko pencurian data sensitif atau eskalasi hak istimewa meningkat. Investigasi lanjutan diperlukan untuk menilai apakah akun telah dikompromikan.

## Rekomendasi

1. **Investigasi Log Lebih Lanjut** – Tinjau semua entri `sshd` sebelum dan sesudah timestamp tersebut untuk menghitung jumlah percobaan gagal, pola IP, dan waktu login.  
2. **Verifikasi Status Akun** – Periksa apakah password akun `haikal` telah diubah atau ada aktivitas tidak sah setelah login berhasil. Pertimbangkan reset kata sandi dan penerapan MFA.  
3. **Terapkan Kebijakan Pembatasan Otentikasi** – Implementasikan rate‑limiting, lockout otomatis setelah sejumlah gagal, serta monitoring real‑time menggunakan teknik D3FEND (misalnya D3-AEM atau D3-CAA) untuk mendeteksi percobaan serupa di masa depan.
