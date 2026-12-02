# Incident Report (IR)

## Informasi Insiden
- Nama Insiden: Aktivitas Penemuan Jaringan Mencurigakan oleh Perangkat Lunak Pihak Ketiga
- Kategori Insiden: Network Reconnaissance / Discovery Activity
- Tanggal & Waktu: 2026-11-17T09:18:01.7617592Z (UTC)
- Log Source: EventChannel (Windows Security Audit)
- Source IP: Tidak tersedia di event (Proses pencipta adalah sistem lokal `WIN-SOCLAB$`)
- Destination IP: 192.168.51.148 (Host yang sama, aktivitas internal loopback atau monitoring local interface)
- Destination Port: N/A
- Host / Agent: win-soclab (IP: 192.168.51.148)
- Severity: Medium (Skor Risiko: 58.64)
- Wazuh Rule ID: 100244
- Status Mitigasi: Belum dilakukan mitigasi otomatis oleh sistem
- MITRE Framework: Tidak ada MITRE ATT&CK yang dinilai relevan berdasarkan bukti alert.

## Analisis Insiden
Alert ini mendeteksi pembuatan proses baru `ARP.EXE` dengan perintah `arp -a`. Berdasarkan data log lengkap (`full_log`), proses tersebut diluncurkan langsung oleh aplikasi pihak ketiga bernama `device-sense.exe`, yang merupakan komponen dari agen Acronis (lokasi: `C:\Program Files\Common Files\Acronis\Agent`). Akun yang menjalankan proses ini adalah akun sistem lokal `WIN-SOCLAB$` dengan SID `S-1-5-18`.

Perintah `arp -a` digunakan untuk menampilkan tabel ARP, yaitu daftar alamat IP dan MAC address perangkat dalam jaringan lokal. Aktivitas ini secara teknis merupakan bentuk *network discovery* atau pemetaan topologi jaringan dasar. Namun, konteks dari log menunjukkan bahwa aktivitas ini bukan dilakukan oleh penyerang eksternal yang mencoba memetakan jaringan internal melalui serangan siber, melainkan merupakan fungsi normal dari agen manajemen backup/restore (Acronis) untuk memantau status perangkat pada subnet lokalnya sendiri.

Meskipun deskripsi rule Wazuh dan metadata MITRE dalam alert mengaitkan perilaku ini dengan teknik *Network Reconnaissance* (T1046), bukti spesifik mengenai eksekusi perintah oleh penyerang, koneksi jaringan keluar yang mencurigakan ke IP eksternal, atau upaya lateral movement tidak ditemukan pada event log. Aktivitas `arp -a` dari agen Acronis adalah konsen dengan fungsi pemantauan perangkat lunak legimitim dan bukan indikasi serangan aktif. Oleh karena itu, teknik MITRE ATT&CK T1046 (Network Discovery) tidak dapat diklasifikasikan sebagai "Observed" atau bahkan "Consistent with" dalam konteks ancaman eksternal yang berhasil dilakukan; ini adalah aktivitas sistemik dari aplikasi pihak ketiga.

## Analisis Dampak
- **Dampak Aktual:** Tidak ada dampak negatif aktual terdeteksi. Aktivitas merupakan bagian dari operasi normal agen perangkat lunak (Acronis) untuk pemantauan jaringan lokal dan tidak mengakibatkan kebocoran data, kompromi akun, atau gangguan layanan.
- **Potensi Dampak:** Jika agen ini dikonfigurasi secara salah sehingga melakukan scan ke segmen jaringan yang lebih luas daripada intended scope, potensi dampaknya adalah pengumpulan informasi topologi jaringan internal oleh pihak ketiga (bukan penyerang), namun risiko ini sangat rendah mengingat perangkat lunak tersebut terinstal resmi dan dijalankan sebagai layanan sistem.

## Rekomendasi
1. **Verifikasi Konfigurasi Agen:** Pastikan agen Acronis (`device-sense.exe`) dikonfigurasi hanya untuk memindai segmen jaringan lokal yang diperlukan sesuai kebijakan keamanan organisasi, bukan seluruh infrastruktur jika tidak dibutuhkan.
2. **Pemantauan Lanjutan (Baseline):** Pertahankan pemantauan terhadap proses `ARP.EXE` dan aplikasi terkait dari vendor pihak ketiga. Jika perilaku berubah menjadi scan ke IP eksternal atau frekuensi eksekusi meningkat secara anomalous, lakukan investigasi lebih lanjut.
3. **Manajemen Aset Perangkat Lunak:** Pastikan lisensi dan versi agen Acronis tetap diperbarui untuk mencegah kerentanan yang mungkin dieksploitasi oleh penyerang di masa depan (meskipun alert ini murni aktivitas discovery legimitim).
