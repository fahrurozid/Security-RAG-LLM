# Incident Report (IR)

## Informasi Insiden
- Nama Insiden: Deteksi Pembuatan Layanan Windows Mencurigakan oleh Administrator Lokal
- Kategori Insiden: Persistence / Service Creation
- Tanggal & Waktu: 2026-11-17T09:14:58.920Z (Event Time)
- Log Source: Microsoft-Windows-Security-Auditing (Event ID 4688) via Wazuh Agent
- Source IP: Tidak tersedia di event
- Destination IP: N/A (Internal Process Creation)
- Destination Port: N/A
- Host / Agent: winsvrad-soclab (192.168.51.146)
- Severity: Medium (Skor Risiko 52.58 berdasarkan Wazuh Rule Level 15 dan skor risiko sistem)
- Wazuh Rule ID: 100249
- Status Mitigasi: Belum dilakukan mitigasi otomatis oleh agen; memerlukan tindakan manual SOC.
- MITRE Framework: T1543.003 (Windows Service), T1059.003 (Windows Command Shell)

## Analisis Insiden
Alert ini mendeteksi pembuatan proses baru (`cmd.exe`) yang dipicu oleh `powershell.exe` milik akun lokal **Administrator** pada host `winsvrad-soclab`. Bukti dari log event menunjukkan bahwa perintah dijalankan adalah: `"C:\\Windows\\system32\\cmd.exe" /c "echo sc.exe create TestService binPath= C:\\Windows\\System32\\notepad.exe"`. Aktivitas ini secara teknis merupakan pembuatan layanan Windows baru bernama `TestService` yang dikonfigurasi untuk menjalankan `notepad.exe` sebagai path eksekusinya.

Berdasarkan konteks MITRE ATT&CK, aktivitas ini konsisten dengan teknik **T1543.003 (Windows Service)** di mana penyerang atau pengguna berprivilege tinggi menggunakan utilitas sistem (`sc.exe`) untuk membuat layanan guna mencapai *persistence* (ketahanan) pada sistem setelah reboot. Selain itu, penggunaan `cmd.exe` dan `powershell.exe` mendukung teknik **T1059.003 (Windows Command Shell)** sebagai metode eksekusi perintah awal.

Meskipun akun yang digunakan adalah "Administrator" lokal dan file target (`notepad.exe`) berada di lokasi sistem standar Windows, perilaku pembuatan layanan dengan nama acak ("TestService") dan penggunaan `echo` untuk menjalankan perintah masih mencurigakan karena sering dikaitkan dengan upaya *persistence* atau instalasi payload. Namun, fakta bahwa path eksekusi adalah aplikasi bawaan yang sah (`notepad.exe`) mengurangi kemungkinan ini sebagai serangan malware aktif saat ini, namun tetap mengindikasikan potensi penyalahgunaan hak akses administrator untuk tujuan persistensi atau persiapan lingkungan (C2 preparation). Tidak ada bukti dalam alert ini mengenai penghapusan log (*Clear Windows Event Logs*) meskipun kandidat ATT&CK tersedia.

## Analisis Dampak
- **Dampak Aktual:** Belum terjadi kompromi sistem yang terkonfirmasi karena payload (`notepad.exe`) adalah aplikasi bawaan dan tidak menunjukkan indikasi eksekusi kode berbahaya atau koneksi keluar (C2) dalam data log saat ini. Namun, layanan baru telah terdaftar di registri Windows.
- **Potensi Dampak:** Jika akun Administrator lokal tersebut dikompromikan oleh penyerang eksternal, teknik serupa dapat digunakan untuk menginstal malware yang lebih persisten dan sulit dideteksi (*hidden services*). Selain itu, jika proses pembuatan layanan dilakukan secara berulang atau dengan nama file yang tidak wajar (masquerading), hal ini bisa mengarah pada eskalasi privilege atau instalasi driver rootkit.

## Rekomendasi
1. **Verifikasi Layanan Baru:** Segera periksa status layanan `TestService` di host `winsvrad-soclab`. Jika ditemukan, hapus layanan tersebut menggunakan perintah `sc delete TestService` dan pastikan file binernya (`notepad.exe`) memang tidak dimodifikasi atau diganti oleh malware (cek hash MD5/SHA256).
2. **Investigasi Konteks Eksekusi:** Lakukan investigasi lebih lanjut terhadap sesi PowerShell yang memicu pembuatan layanan ini untuk memastikan apakah aktivitas tersebut dilakukan secara sah oleh administrator sistem atau merupakan hasil dari kredensial Administrator lokal yang telah dicuri (*credential theft*). Periksa log login dan riwayat proses parent sebelum eksekusi.
3. **Penguatan Kontrol Akses & Monitoring:** Pertimbangkan menerapkan prinsip *Least Privilege* dengan membatasi hak akses akun "Administrator" lokal hanya pada tugas administratif tertentu, bukan untuk operasi rutin sistem. Tingkatkan pemantauan terhadap aktivitas pembuatan layanan (`sc.exe create`, `powershell` + `cmd`) menggunakan deteksi perilaku (behavioral detection) yang lebih ketat di lingkungan SOC Anda.
