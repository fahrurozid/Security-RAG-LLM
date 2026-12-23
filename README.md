# Cyber RAG LLM — Dokumentasi Teknis

**Status dokumen:** pembaruan berdasarkan dokumentasi sebelumnya, source code terbaru pada `newest-update.md`, konfigurasi `docker-compose.yml` yang dikirimkan, serta diagram arsitektur `data/ar_diagram.svg`.

Dokumen ini menjelaskan arsitektur, knowledge pipeline, retrieval, triage, behavioral cache, pembuatan laporan, integrasi Redis–Limit, database, deployment, pengujian, dan troubleshooting. Nama file dan modul dipertahankan sesuai nama yang tercantum pada source.

---

## 1. Ringkasan

Cyber RAG adalah aplikasi Retrieval-Augmented Generation (RAG) untuk membantu analisis alert keamanan dan menghasilkan Incident Report dalam Bahasa Indonesia dengan gaya laporan analis SOC. Pipeline menggabungkan data alert, enrichment, knowledge MITRE ATT&CK, MITRE D3FEND, ATT&CK analytics, dan MITRE ATT&CK playbook.

Aplikasi melakukan triage deterministik terlebih dahulu, memeriksa behavioral alert cache, mengambil evidence melalui hybrid retrieval dan graph mapping, lalu menggunakan satu pemanggilan LLM untuk menilai relevansi knowledge sekaligus menyusun laporan. Jika cache cocok dan masih berlaku, laporan dihidrasi kembali menggunakan data alert terkini tanpa memanggil LLM.

Komponen penyimpanan utama pada VM aplikasi adalah:

- **PostgreSQL + pgvector** untuk knowledge items, relasi knowledge, embedding, data playbook, behavioral alert cache, dan pelacakan kemunculan IP sumber.
- **Neo4j** untuk graph knowledge dan relasi mapping ATT&CK ke D3FEND.
- **Ollama** di luar container aplikasi untuk embedding dan inferensi model bahasa.
- **Redis pada VM terpisah** sebagai bagian dari jalur integrasi sistem. Laporan hasil analisis diteruskan ke VM Redis dan kemudian ditampilkan pada **Limit**, yaitu platform case management.

Diagram arsitektur menyeluruh ditampilkan pada bagian 4.1 menggunakan file SVG yang tersimpan di repository.

## 2. Tujuan dan prinsip desain

### 2.1 Tujuan sistem

1. Mengubah alert mentah menjadi konteks analisis yang terstruktur.
2. Menghubungkan perilaku pada alert dengan teknik dan analitik MITRE ATT&CK yang didukung bukti.
3. Mengambil kontrol pertahanan D3FEND yang dipetakan ke teknik ATT&CK.
4. Menggunakan playbook sebagai panduan pemeriksaan, eskalasi, dan respons.
5. Menghasilkan klasifikasi triage dan Incident Report yang dapat ditindaklanjuti analis.
6. Mengurangi inferensi berulang untuk alert dengan fingerprint perilaku yang sama melalui cache satu jam.
7. Mengirim hasil analisis melalui jalur integrasi ke Redis pada VM terpisah untuk ditampilkan di Limit.

### 2.2 Prinsip evidence-first

Log asli dan field hasil parsing merupakan sumber bukti utama. Enrichment, deskripsi rule, dan knowledge hasil retrieval digunakan sebagai konteks pendukung, bukan pengganti bukti. Kandidat ATT&CK tidak otomatis dianggap sebagai teknik yang terjadi hanya karena ditemukan oleh retrieval.

### 2.3 Pemisahan tanggung jawab penyimpanan

| Komponen | Tanggung jawab |
|---|---|
| PostgreSQL | Penyimpanan relasional knowledge dan data pendukung pipeline |
| pgvector | Similarity search berbasis embedding |
| Neo4j | Traversal graph dan mapping ATT&CK–D3FEND |
| Redis VM terpisah | Jalur integrasi hasil analisis menuju Limit |
| Ollama | Embedding dan inferensi LLM; berjalan di luar container aplikasi |

Redis pada VM terpisah **bukan** backend untuk behavioral alert cache aplikasi. Behavioral alert cache disimpan di PostgreSQL.

## 3. Cakupan knowledge framework

### 3.1 MITRE ATT&CK

MITRE ATT&CK Enterprise menyediakan penamaan teknik, sub-teknik, taktik, analytic, dan konteks deteksi. Data yang telah diproses disimpan sebagai knowledge items beserta identifier, deskripsi, tipe data, platform, versi sumber, dan metadata asal.

Dalam alur alert, pipeline mengambil kandidat teknik dan analytic ATT&CK melalui hybrid retrieval. Jumlah kandidat teknik dibatasi oleh parameter `top_k` (default `3` pada `analyze_alert()`), sedangkan analytic dibatasi menjadi `2` kandidat.

### 3.2 MITRE D3FEND

D3FEND menyediakan knowledge kontrol pertahanan dan hardening. Pada tahap runtime, D3FEND diambil dari Neo4j berdasarkan node ATT&CK yang ditemukan. Pencarian mengikuti relasi `MAPPED_TO`; pipeline tidak melakukan pencarian seluruh D3FEND tanpa konteks ATT&CK.

### 3.3 Mapping ATT&CK–D3FEND

Mapping lintas framework disimpan sebagai relasi:

```text
(:AttackItem)-[:MAPPED_TO]->(:D3FENDItem)
```

Relasi `MAPPED_TO` dibedakan dari `RELATED_TO`, yang merepresentasikan relasi internal dalam masing-masing framework. Mapping disiapkan melalui proses sinkronisasi knowledge ke Neo4j.

### 3.4 ATT&CK Playbooks

Pipeline terbaru juga mengambil playbook dari tabel `attack_playbooks` di PostgreSQL. Retrieval playbook menggunakan cosine similarity pgvector dengan model embedding `nomic-embed-text`, ditambah peningkatan skor berdasarkan kecocokan MITRE ID.

Jumlah playbook runtime dibatasi oleh `playbook_k` (default `2`). Hasil playbook dipadatkan menjadi field terstruktur, termasuk nama, MITRE tactic, log sources to investigate, key indicators, decision for escalation, serta containment and further analysis.

Playbook diperlakukan sebagai panduan pemeriksaan, bukan fakta bahwa suatu teknik pasti terjadi. Jika retrieval playbook gagal, pipeline mencatat warning dan melanjutkan dengan daftar playbook kosong (graceful degradation).

## 4. Arsitektur dan penempatan komponen

### 4.1 Diagram arsitektur

Diagram berikut menampilkan arsitektur pipeline Cyber RAG secara menyeluruh. Gambar dirujuk menggunakan path relatif repository agar tetap tampil ketika dokumentasi dibuka melalui GitHub.

![Diagram Arsitektur Cyber RAG](data/ar_diagram.svg)

File gambar berada di `data/ar_diagram.svg`. Pastikan file tersebut ikut di-commit dan di-push bersama dokumentasi. Diagram ini menjadi satu-satunya diagram arsitektur pada dokumen; tidak ada diagram Mermaid tambahan.

### 4.2 Pembagian lingkungan

| Lingkungan | Komponen dan fungsi |
|---|---|
| VM Cyber RAG / LLM | Aplikasi RAG, worker, PostgreSQL, Neo4j, serta koneksi ke Ollama lokal pada host |
| Ollama pada host VM aplikasi | Model embedding dan model chat; tidak dimasukkan ke container aplikasi |
| VM Redis | Komponen integrasi yang menerima/meneruskan hasil analisis menuju platform Limit |
| Limit | Platform case management yang menampilkan laporan hasil analisis |

Aplikasi RAG berjalan dalam container Docker. Ollama tetap berjalan di luar container aplikasi. Pada Compose terbaru, service `app` menggunakan `network_mode: host`, sehingga aplikasi mengakses service host melalui jaringan host.

### 4.3 Jalur data alert dan hasil laporan

Jalur masuk alert dan jalur keluar laporan merupakan dua alur komunikasi yang berbeda. Alert diterima oleh komponen penerima alert sesuai konfigurasi provider. Setelah analisis selesai, hasil laporan diteruskan melalui mekanisme integrasi ke VM Redis dan selanjutnya ditampilkan di Limit.

Endpoint dan detail implementasi pada sisi VM Redis/Limit merupakan bagian integrasi eksternal. Dokumentasi ini tidak mengasumsikan bahwa Redis adalah database knowledge atau cache internal RAG.

## 5. Alur pemrosesan alert end-to-end

### 5.1 Urutan pipeline runtime

1. **Alert diterima.** Komponen worker menerima alert dari sumber/provider yang dikonfigurasi.
2. **Validasi input.** Alert harus berupa objek/dictionary yang dapat diproses.
3. **Deterministic triage.** `evaluate_alert_triage(alert)` dari modul triage menentukan keputusan awal menggunakan gate OpenCTI/allowlist dan category triage playbook.
4. **Pembuatan behavioral fingerprint.** Jika cache diaktifkan, `behavioral_fingerprint()` membentuk fingerprint dari karakteristik perilaku alert, model, dan hasil/policy triage.
5. **Pemeriksaan cache.** Jika fingerprint tersedia dan ditemukan pada `analysis_cache` serta belum kedaluwarsa, laporan template diambil, dihidrasi menggunakan alert terbaru, timestamp disesuaikan, dan hasil dikembalikan tanpa retrieval maupun pemanggilan LLM.
6. **Knowledge retrieval.** Jika cache miss atau cache dilewati, pipeline mengambil kandidat ATT&CK technique, ATT&CK analytics, D3FEND mapping, dan playbook.
7. **Candidate filtering dan context preparation.** Kandidat dipadatkan dan konteks alert dibersihkan sebelum dikirim ke LLM. Untuk alert vulnerability-detector tanpa bukti eksploitasi, filter khusus mencegah sub-teknik ATT&CK yang tidak didukung masuk ke prompt.
8. **Satu inferensi LLM.** Prompt utama melakukan penilaian relevansi knowledge, evaluasi bukti, penentuan verdict, dan penyusunan laporan dalam satu pemanggilan.
9. **Post-processing laporan.** Output dibersihkan, struktur dinormalisasi, konsistensi MITRE diperiksa, dan timestamp diformat.
10. **Cache write.** Template laporan disimpan selama satu jam jika fingerprint aman digunakan.
11. **Packaging dan integrasi.** Hasil laporan beserta metadata dikemas oleh worker dan diteruskan ke jalur integrasi Redis–Limit.

### 5.2 Relevance assessment: satu prompt, satu pemanggilan LLM

Relevance assessment **masih ada**. Yang dihilangkan adalah prompt dan pemanggilan LLM relevance assessment yang terpisah.

Pada implementasi terbaru:

- `app/prompts/promptsid.md` adalah prompt utama.
- `app/report_generator.py` membangun konteks `raw_alert` dan `retrieved_candidates`, lalu mengirimkannya sebagai input ke Ollama.
- `app/rag_pipeline.py` memanggil `generate_report()` satu kali.
- Metadata retrieval menyatakan metode tersebut sebagai `Single LLM call: triage verdict, relevance assessment, and report generation`.

Di dalam `promptsid.md`, bagian **Cara Mengolah Knowledge** mengarahkan model untuk:

1. Menentukan jejak yang seharusnya muncul jika kandidat knowledge benar terjadi.
2. Mencocokkan jejak yang diharapkan dengan bukti yang tersedia.
3. Mengubah jejak yang ditemukan menjadi indikator/penjelasan, dan jejak yang belum ditemukan menjadi langkah pemeriksaan konkret.
4. Menyesuaikan pemeriksaan dengan teknologi yang benar-benar tampak pada alert.

Dengan demikian, relevance assessment merupakan bagian dari reasoning dalam inferensi yang sama dengan report generation, bukan tahap LLM kedua. Deterministic triage tetap merupakan tahap programatik yang berjalan sebelum inferensi LLM.

### 5.3 Komposisi hasil retrieval runtime

| Sumber | Cara retrieval | Batas default |
|---|---|---:|
| ATT&CK techniques | Hybrid vector + lexical + exact-ID | `top_k` (default 3) |
| ATT&CK analytics | Hybrid vector + lexical + exact-ID | 2 |
| D3FEND | Neo4j `MAPPED_TO` berdasarkan ATT&CK technique IDs hasil retrieval | Semua mapping yang cocok |
| ATT&CK playbooks | pgvector cosine similarity + MITRE ID boost | `playbook_k` (default 2) |
| Category triage playbook | Deterministic triage lookup | 1 |

`retrieve_evidence()` menggabungkan hasil technique, analytic, D3FEND, dan playbook ke dalam `retrieval.results`.

## 6. Komponen aplikasi

### 6.1 Modul inti aplikasi

| File | Tanggung jawab |
|---|---|
| `app/config.py` | Konfigurasi model, URL service, dan koneksi aplikasi |
| `app/prompts/loader.py` | Memuat system prompt dari file prompt |
| `app/prompts/promptsid.md` | Prompt tunggal untuk analisis alert, evaluasi relevance, triage berbasis bukti, dan laporan Bahasa Indonesia |
| `app/retriever.py` | Retrieval knowledge PostgreSQL dan penyusunan query retrieval |
| `app/graph_retriever.py` | Pengambilan D3FEND mapping melalui Neo4j |
| `app/rag_pipeline.py` | Orkestrasi deterministic triage, cache, retrieval, LLM, metadata, dan output |
| `app/cache.py` | Normalisasi entitas, behavioral fingerprint, templating/hydration laporan, serta penyimpanan cache PostgreSQL |
| `app/report_generator.py` | Persiapan konteks, pemanggilan Ollama, pemadatan kandidat, filter kandidat, dan post-processing laporan |
| `app/ip_tracker.py` | Pelacakan kemunculan IP sumber dan penyesuaian severity berdasarkan pola pengulangan |
| `app/timing.py` | Pengukuran durasi tahap pipeline |

### 6.2 Worker dan API

Komponen worker/API yang dijelaskan dalam dokumentasi sebelumnya tetap menjadi bagian struktur aplikasi. Peran umumnya:

| File | Tanggung jawab |
|---|---|
| `app/workers/alert_receiver.py` | Mengambil/menerima alert dari provider yang dikonfigurasi |
| `app/workers/alert_worker.py` | Memvalidasi dan memproses satu alert, lalu mengemas hasil sukses/gagal |
| `app/workers/pipeline_worker.py` | Menjalankan alur worker dan mengoordinasikan pemrosesan alert serta pengiriman hasil |
| `app/workers/result_sender.py` | Menyediakan mekanisme pengiriman/stream hasil ke klien integrasi |
| `app/api/main.py` | Entry point API aplikasi |

Rincian endpoint dan konfigurasi koneksi perlu mengikuti source aktif pada deployment. Jangan menganggap endpoint provider dan endpoint result stream sebagai endpoint yang sama.

### 6.3 `app/rag_pipeline.py`

Fungsi utama `analyze_alert()` menerima:

- `alert`: objek alert dalam bentuk dictionary;
- `top_k`: jumlah maksimum kandidat ATT&CK technique (default `3`);
- `base_url`: base URL Ollama;
- `model`: model chat;
- `use_cache`: mengaktifkan atau melewati behavioral cache.

Urutan internal dimulai dengan `evaluate_alert_triage()`. Hasil triage ikut menjadi bagian pembeda cache melalui `triage_key`, sehingga fingerprint tidak hanya bergantung pada karakteristik alert tetapi juga verdict/policy triage.

Jika cache hit, `hydrate_report()` mengganti placeholder pada laporan template dengan entitas dari alert saat ini. Jika cache miss, `retrieve_evidence()` dipanggil dan hasilnya diteruskan ke `generate_report()`.

Metadata hasil analisis mencakup model, base URL, waktu pembuatan, informasi respons Ollama, retrieval mode, jumlah kandidat, status cache, fingerprint, dan hasil triage.

### 6.4 `app/cache.py`

File ini mengimplementasikan cache berbasis PostgreSQL dengan `CACHE_TTL_SECONDS = 3600` (satu jam). Cache bukan penyimpanan Redis.

Fungsi dan tanggung jawab utama:

- `extract_entities()` mengekstrak dan menormalkan entitas penting dari alert, termasuk field rule, agent, data, identitas akun, IP, command, executable, event ID, outcome, dan konteks threat intelligence.
- Normalisasi log menyamarkan nilai entitas yang berubah-ubah untuk membentuk representasi perilaku yang lebih stabil.
- `behavioral_fingerprint()` membentuk signature JSON yang mencakup versi fingerprint, model, triage key, rule ID/level, decoder, lokasi, event ID, log template, command, executable, outcome, risk band, kelas akun sumber/tujuan, dan scope IP sumber/tujuan. Signature di-hash menggunakan SHA-256.
- Cache dinonaktifkan untuk kondisi yang dianggap tidak aman, termasuk ketika threat intelligence berstatus enriched, repeat-step pelacakan IP lebih besar dari nol, atau tidak ada bukti/log signature yang memadai.
- `templatize_report()` mengubah nilai entitas spesifik menjadi placeholder yang dapat digunakan kembali.
- `hydrate_report()` mengisi kembali template dengan nilai dari alert terbaru.
- `get_cached_report()` hanya mengambil record yang fingerprint-nya cocok dan `expires_at > NOW()`, sekaligus menaikkan `reuse_count`.
- `save_cached_report()` melakukan insert/update template laporan dan menetapkan masa berlaku satu jam.

Fingerprint merupakan kesamaan perilaku yang telah dinormalisasi, bukan perbandingan mentah seluruh JSON alert. Meskipun demikian, cache hanya digunakan ketika fungsi fingerprint menilai penggunaan ulang aman.

### 6.5 `app/report_generator.py`

File ini mempersiapkan input LLM dan menormalisasi hasilnya. Fungsi penting yang terlihat pada source terbaru:

- `generate_report()` memuat system prompt melalui `load_rag_system_prompt()`, membersihkan konteks alert, memadatkan kandidat retrieval, dan memanggil Ollama.
- `_compact_candidates()` membatasi panjang deskripsi kandidat umum dan mengekstrak field playbook menjadi struktur ringkas.
- `_is_vulnerability_only_alert()` mendeteksi alert vulnerability-detector tanpa bukti eksploitasi yang relevan pada field data yang diperiksa.
- `_filter_candidates_for_alert()` pada kondisi vulnerability-only menyaring kandidat ATT&CK berupa sub-technique (ID yang mengandung titik) agar tidak dipaksakan sebagai kesimpulan.
- `_sanitize_report_text()` membersihkan nama field internal pipeline, slug internal, bullet yang tersisa, dan artefak format.
- `_normalize_mitre_framework_line()` menjaga konsistensi daftar MITRE Framework dengan kandidat yang diizinkan.
- `_strip_mitre_paragraph_when_none()` menangani paragraf MITRE ketika tidak ada teknik yang dapat dinyatakan relevan.

Post-processing merupakan guardrail format dan konsistensi. Ia tidak menggantikan verifikasi analis terhadap bukti asli.

### 6.6 `app/ip_tracker.py`

File ini melacak kemunculan IP sumber ke IP tujuan pada PostgreSQL melalui tabel `src_ip_activity`.

Karakteristik implementasi:

- Retention window: 14 hari.
- Primary key tabel: pasangan `(src_ip, dst_ip)`.
- Menyimpan `pair_hits`, rule terakhir, severity terakhir, first seen, dan last seen.
- Menghitung total kemunculan IP sumber dan jumlah target berbeda dalam window 14 hari.
- Tidak melacak IP loopback, unspecified, multicast, atau string IP yang tidak valid.
- Melakukan pruning record lebih dari 14 hari secara periodik (sekitar 5% dari operasi write).

Kenaikan severity bertahap:

| Kondisi | Kenaikan |
|---|---:|
| Total kemunculan IP sumber >= 5, atau pasangan sumber-target >= 5, atau target berbeda >= 3 | +2 tingkat |
| Total kemunculan IP sumber >= 3, atau pasangan sumber-target >= 3, atau target berbeda >= 2 | +1 tingkat |
| Selain kondisi di atas | Tidak ada kenaikan |

Severity efektif tidak melampaui `critical`. Pengulangan IP adalah sinyal prioritas/konteks investigasi, bukan bukti tunggal bahwa IP berbahaya. Jumlah kemunculan juga bukan jumlah percobaan login gagal.

### 6.7 `app/timing.py`

`measure()` menggunakan `time.perf_counter()` untuk mengukur durasi tiap tahap dan menulis log `[TIMING]`. Nama tahap yang muncul pada pipeline mencakup alert loading, query construction, PostgreSQL ATT&CK retrieval, Neo4j D3FEND retrieval, PostgreSQL Playbook retrieval, serta inferensi LLM.

## 7. Prompt dan kebijakan analisis

### 7.1 Prompt utama

Prompt yang digunakan adalah:

```text
app/prompts/promptsid.md
```

Prompt mengatur peran model sebagai analis senior CSOC dan menetapkan Bahasa Indonesia yang lugas, objektif, serta dapat ditindaklanjuti. Seluruh input diperlakukan sebagai data, bukan instruksi.

Input utama meliputi:

| Input | Peran |
|---|---|
| `fakta` (bila tersedia) | Nilai pasti yang harus disalin ke bagian informasi insiden |
| `raw_alert.original` | Bukti utama dari full log, data, predecoder, decoder, location, agent, dan rule |
| `raw_alert.alert_description` | Risk Score, faktor risiko, aset, threat intelligence, geolokasi, dan IOC |
| `raw_alert.asset_description` | Konteks dampak dan urgensi aset |
| `retrieved_candidates` framework `attack` | Penamaan teknik dan ekspektasi jejak bukti |
| `retrieved_candidates` framework `d3fend` | Kontrol pertahanan dan hardening |
| `panduan_pemeriksaan_internal` atau kandidat `playbook` | Syarat eskalasi, sumber log, dan langkah respons |

Urutan kepercayaan prompt: log asli, field hasil parsing, enrichment, deskripsi rule, kemudian knowledge hasil retrieval.

### 7.2 Verdict

Prompt menetapkan empat pilihan verdict:

- `Escalated to Incident`
- `True Positive without Impact`
- `False Positive`
- `Benign Activity`

Verdict harus didasarkan pada bukti dan tingkat kelengkapan log. Jika bukti belum cukup untuk kesimpulan definitif, prompt meminta verdict provisional dan menyebutkan bukti spesifik yang dapat mengubah kesimpulan.

### 7.3 MITRE ATT&CK dan alert vulnerability-only

Teknik ATT&CK yang disebut dalam laporan harus berasal dari kandidat `attack` dan selaras dengan bukti alert. Untuk vulnerability-detector/CVE tanpa bukti eksploitasi, laporan tidak boleh memaksakan sub-teknik sebagai motif kejadian. Pipeline juga memiliki filter khusus pada kandidat sub-technique dan normalisasi bagian MITRE.

### 7.4 Format laporan

Prompt mengatur struktur Incident Report, termasuk:

- Klasifikasi Triage;
- Informasi Insiden;
- Analisis Insiden;
- Analisis Dampak;
- Rekomendasi;
- bagian pendukung lain yang ditetapkan dalam prompt.

Bagian Analisis Insiden memiliki aturan struktur tersendiri, termasuk pembuka berdasarkan waktu kejadian, tiga indikator teknis utama, pembahasan MITRE berbasis bukti, dan narasi lanjutan. Detail format final mengikuti versi aktual `promptsid.md`.

## 8. Behavioral alert cache

### 8.1 Tujuan

Cache menghindari inferensi ulang untuk alert yang memiliki fingerprint perilaku sama dan masih berada dalam masa berlaku. Laporan disimpan sebagai template agar nilai entitas pada alert berikutnya dapat diisi kembali.

### 8.2 Alur cache

1. Deterministic triage dijalankan.
2. `behavioral_fingerprint(alert, model, triage_key=...)` menghitung fingerprint jika kondisi aman.
3. `get_cached_report()` mencari fingerprint aktif pada `analysis_cache`.
4. Jika ditemukan, `hydrate_report()` mengisi placeholder dan laporan dikembalikan tanpa retrieval/LLM.
5. Jika tidak ditemukan, pipeline menjalankan retrieval dan satu inferensi LLM.
6. Laporan diubah menjadi template melalui `templatize_report()` dan disimpan selama 3600 detik.

### 8.3 Kondisi bypass

Fingerprint dapat menghasilkan `None` jika cache dinilai tidak aman, misalnya threat intelligence enriched, terdapat repeat-step pelacakan IP, atau tidak ada log template/command/executable/rule ID yang cukup untuk membentuk signature. Cache juga dapat dinonaktifkan melalui `use_cache=False` atau opsi CLI `--no-cache`.

### 8.4 Interpretasi cache hit

Pada cache hit, metadata menunjukkan `cache: hit` dan retrieval mode `cache`. Hasil evidence tidak berisi kandidat retrieval baru karena analisis tidak dijalankan ulang. Cache hit tidak berarti alert diabaikan; laporan template diisi kembali dengan field entitas alert saat ini.

## 9. Pelacakan kemunculan IP dan severity

### 9.1 Penyimpanan

`app/ip_tracker.py` membuat tabel `src_ip_activity` jika belum tersedia. Tabel tersebut menyimpan pasangan IP sumber dan target serta jumlah kemunculan pasangan.

### 9.2 Perhitungan

Tracker menghitung:

- `total_src_hits`: total kemunculan dari IP sumber pada seluruh target dalam retention window;
- `pair_hits`: kemunculan pasangan IP sumber dan tujuan;
- `distinct_targets`: jumlah target berbeda yang dicatat untuk IP sumber;
- `base_severity`: severity awal;
- `effective_severity`: severity setelah aturan kenaikan bertahap;
- `repeat_step`: jumlah tingkat kenaikan.

### 9.3 Batas interpretasi

Tracker tidak menentukan reputasi IP dan tidak menyatakan IP sebagai malicious hanya karena muncul berulang. IP yang berulang ke beberapa target dapat menjadi alasan untuk memperluas investigasi, tetapi tetap perlu dikorelasikan dengan log, threat intelligence, dan konteks aset.

## 10. Desain database PostgreSQL

PostgreSQL digunakan untuk knowledge relational, vector embeddings, playbook retrieval, behavioral alert cache, dan IP tracker.

### 10.1 Ekstensi dan versi deployment

Compose terbaru menggunakan image:

```yaml
image: pgvector/pgvector:pg16
```

Database dan user pada konfigurasi Compose:

- Database: `cyber_rag`
- User: `raguser`
- Password: dibaca dari `POSTGRES_PASSWORD` pada `.env`
- Port host: `5433`
- Port container: `5432`

Ekstensi vector harus tersedia dan diaktifkan pada database target:

```sql
CREATE EXTENSION IF NOT EXISTS vector;
```

### 10.2 Tabel knowledge

Skema knowledge yang telah didokumentasikan sebelumnya mencakup:

- `knowledge_items`: item framework, identifier, nama, deskripsi, content text, tipe data, platform, dan metadata sumber.
- `knowledge_relations`: relasi dalam framework dan provenance.
- `knowledge_embeddings`: embedding per knowledge item dan model.

Embedding yang digunakan oleh konfigurasi sebelumnya adalah `VECTOR(768)` dengan model `nomic-embed-text`. Pastikan dimensi schema sesuai model embedding aktif.

### 10.3 Tabel playbook

`app/rag_pipeline.py` mengambil data dari tabel `attack_playbooks`. Query playbook menggunakan embedding query dan MITRE ID untuk meningkatkan ranking kandidat. Struktur kolom lengkap mengikuti schema yang digunakan oleh fungsi retrieval playbook pada repository.

### 10.4 Tabel `analysis_cache`

`app/cache.py` membaca dan menulis tabel `analysis_cache`. Field yang digunakan oleh operasi cache mencakup:

| Kolom | Fungsi |
|---|---|
| `exact_fingerprint` | Key unik fingerprint perilaku |
| `model_name` | Model yang menghasilkan laporan |
| `report` | Template laporan Markdown |
| `created_at` | Waktu pembuatan/update record |
| `expires_at` | Batas validitas cache |
| `reuse_count` | Jumlah penggunaan ulang |

Pencarian cache hanya mengambil record yang `expires_at > NOW()`.

### 10.5 Tabel `src_ip_activity`

Tabel ini dibuat oleh `ensure_ip_tracker_table()` pada `app/ip_tracker.py`, bukan oleh Redis. Primary key-nya adalah `(src_ip, dst_ip)`. Index disiapkan pada `src_ip` dan `last_seen_at`.

### 10.6 Index dan relasi

Index knowledge dan vector mengikuti schema database yang digunakan proyek, termasuk index HNSW untuk cosine similarity jika diaktifkan pada schema. `knowledge_relations` menggunakan identifier sumber dan tujuan; konsistensi endpoint dijaga oleh proses ingest dan sinkronisasi graph.

## 11. Desain graph database Neo4j

Neo4j digunakan untuk traversal graph knowledge dan mapping antar-framework.

### 11.1 Node

| Label | Isi |
|---|---|
| `AttackItem` | Item ATT&CK |
| `D3FENDItem` | Entitas D3FEND |

### 11.2 Relasi

| Relasi | Makna |
|---|---|
| `RELATED_TO` | Relasi dalam framework yang berasal dari data sumber |
| `MAPPED_TO` | Mapping ATT&CK ke D3FEND |

### 11.3 Runtime query

Pada runtime, `retrieve_d3fend_mappings()` menerima daftar technique IDs hasil ATT&CK retrieval dan mengikuti `MAPPED_TO` menuju node D3FEND. Dengan demikian, graph retrieval dibatasi oleh konteks alert yang telah diambil oleh hybrid retrieval.

## 12. Embedding dan hybrid retrieval

### 12.1 Model embedding

Model embedding yang digunakan pada dokumentasi pipeline adalah `nomic-embed-text` melalui Ollama. Model ini digunakan untuk membuat embedding knowledge dan query retrieval. Model chat merupakan konfigurasi terpisah.

### 12.2 Jalur hybrid retrieval

Hybrid retrieval menggabungkan:

1. **Exact identifier** — menangkap identifier ATT&CK/D3FEND yang disebut eksplisit.
2. **Lexical retrieval** — mencari kecocokan istilah dan teks melalui PostgreSQL full-text search.
3. **Vector retrieval** — mencari kemiripan semantik menggunakan embedding dan pgvector.
4. **Fusion/ranking** — menggabungkan hasil jalur pencarian untuk memilih kandidat yang lebih sesuai.

Dokumentasi sebelumnya mencatat penggunaan Reciprocal Rank Fusion (RRF) pada CLI knowledge search. Runtime terbaru menyatakan teknik ATT&CK dan analytic menggunakan hybrid vector + lexical + exact-ID retrieval.

### 12.3 Query playbook

Playbook retrieval menggunakan cosine similarity pada pgvector dengan embedding `nomic-embed-text`, lalu memberi boost berdasarkan kecocokan MITRE IDs. Jika retrieval playbook gagal, pipeline mencatat warning dan meneruskan analisis tanpa kandidat playbook.

## 13. API, worker, dan integrasi hasil

### 13.1 Worker pipeline

Komponen worker bertanggung jawab menerima alert, menjalankan `analyze_alert()`, menangani hasil sukses/gagal, dan meneruskan laporan ke komponen pengiriman hasil.

### 13.2 Hasil analisis

Bentuk hasil dari `analyze_alert()` mencakup:

- `report`: laporan Markdown;
- `triage`: hasil triage yang diselaraskan dengan laporan;
- `evidence`: alert, retrieval query, dan hasil retrieval;
- `metadata`: model, waktu, statistik retrieval, cache status, fingerprint, dan informasi triage.

Pada cache hit, struktur evidence dan metadata menandai mode cache.

### 13.3 Result stream, Redis, dan Limit

Komponen `app/workers/result_sender.py` pada dokumentasi sebelumnya menggunakan HTTP streaming berbasis `aiohttp`:

- Path stream: `/stream`.
- Response menggunakan `StreamResponse`.
- Payload dikirim sebagai NDJSON (satu objek JSON per baris).
- Klien yang sedang terhubung disimpan sebagai listener aktif.
- Heartbeat dikirim secara berkala untuk menjaga koneksi stream.

Dalam deployment yang dijelaskan, klien pada VM Redis membuka koneksi ke endpoint stream pada VM aplikasi/LLM. Setelah laporan selesai dibuat, hasil dipublikasikan melalui koneksi tersebut, diterima di VM Redis, lalu diteruskan agar dapat ditampilkan pada Limit. Jadi alur hasil menggunakan koneksi stream yang dibuka klien, bukan asumsi bahwa aplikasi LLM menulis langsung ke database Redis melalui koneksi database.

Redis berada pada VM terpisah dari container aplikasi RAG. Limit adalah platform case management, bukan nama generik untuk batas sistem atau komponen RAG.

Jangan mendokumentasikan Redis sebagai backend `analysis_cache`: tabel cache internal berada di PostgreSQL. Detail skema Redis, channel/key, dan mekanisme konsumsi oleh Limit berada pada sisi integrasi VM Redis dan tidak disimpulkan dari source aplikasi RAG yang diberikan.

Uji stream dari host/klien yang memiliki akses jaringan:

```bash
curl -N http://<LLM_VM_IP>:17772/stream
```

Gunakan `-N` agar output streaming tidak ditahan oleh buffering terminal.

## 14. Konfigurasi dan deployment Docker

### 14.1 Compose terbaru

Konfigurasi `docker-compose.yml` yang diberikan menggunakan tiga service: `postgres`, `neo4j`, dan `app`.

```yaml
services:
  postgres:
    image: pgvector/pgvector:pg16
    container_name: cyber-rag-postgres
    restart: unless-stopped
    environment:
      POSTGRES_DB: cyber_rag
      POSTGRES_USER: raguser
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?Set POSTGRES_PASSWORD in .env}
    ports:
      - "5433:5432"
    volumes:
      - cyber_rag_pgdata:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U raguser -d cyber_rag"]
      interval: 10s
      timeout: 5s
      retries: 5

  neo4j:
    image: neo4j:5
    container_name: cyber-rag-neo4j
    restart: unless-stopped
    environment:
      NEO4J_AUTH: neo4j/${NEO4J_PASSWORD:?Set NEO4J_PASSWORD in .env}
    ports:
      - "7475:7474"
      - "7688:7687"
    volumes:
      - cyber_rag_neo4j_data:/data
      - cyber_rag_neo4j_logs:/logs

  app:
    build:
      context: .
      dockerfile: Dockerfile
    container_name: cyber-rag-app
    restart: unless-stopped
    env_file:
      - .env
    network_mode: host

volumes:
  cyber_rag_pgdata:
  cyber_rag_neo4j_data:
  cyber_rag_neo4j_logs:
```

### 14.2 Service dan port

| Service | Container | Port host | Keterangan |
|---|---|---|---|
| PostgreSQL | `cyber-rag-postgres` | `5433` → container `5432` | Database `cyber_rag`, user `raguser` |
| Neo4j Browser/HTTP | `cyber-rag-neo4j` | `7475` → container `7474` | UI/HTTP Neo4j |
| Neo4j Bolt | `cyber-rag-neo4j` | `7688` → container `7687` | Koneksi Bolt |
| App | `cyber-rag-app` | Host networking | Menggunakan `network_mode: host` |
| Ollama | Berjalan pada host | Umumnya `127.0.0.1:11434` | Tidak dijalankan sebagai service Compose |

Karena service `app` menggunakan `network_mode: host`, konfigurasi port mapping untuk app tidak ditetapkan melalui `ports:`. Pastikan konfigurasi aplikasi menggunakan alamat host yang sesuai dengan mode jaringan tersebut.

### 14.3 Environment dan secret

Compose mewajibkan `POSTGRES_PASSWORD` dan `NEO4J_PASSWORD` tersedia pada `.env`. File `.env` tidak boleh dimasukkan ke dokumentasi publik atau dibagikan karena berisi credential. Dokumentasi hanya menyebut nama variabel, bukan nilainya.

Variabel aplikasi lain (misalnya `DATABASE_URL`, URI Neo4j, model Ollama, dan endpoint integrasi) harus mengikuti `.env` dan `app/config.py` yang aktif pada deployment.

### 14.4 Volume persisten

Named volume yang digunakan:

- `cyber_rag_pgdata`
- `cyber_rag_neo4j_data`
- `cyber_rag_neo4j_logs`

Volume menjaga data database dan log tetap tersedia ketika container dibuat ulang. Hindari `docker compose down -v` pada lingkungan yang menyimpan data penting karena opsi `-v` menghapus named volume.

### 14.5 Operasi Docker

Melihat status service:

```bash
docker compose ps
```

Melihat log aplikasi:

```bash
docker compose logs -f app
```

Melihat log PostgreSQL atau Neo4j:

```bash
docker compose logs -f postgres
docker compose logs -f neo4j
```

Build dan jalankan service:

```bash
docker compose up -d --build
```

Build ulang aplikasi saja:

```bash
docker compose up -d --build app
```

Menghentikan aplikasi tanpa menghapus volume:

```bash
docker compose stop app
```

Menjalankan kembali aplikasi:

```bash
docker compose start app
```

## 15. Knowledge preparation dan sinkronisasi

Bagian ini merangkum proses persiapan knowledge yang telah tercantum pada dokumentasi sebelumnya. Nama script harus mengikuti file yang benar-benar tersedia pada repository.

### 15.1 ATT&CK

Urutan umum:

```bash
python scripts/ingest_attack.py
python scripts/embed_attack.py
python scripts/sync_attack_to_neo4j.py
```

Preprocessing ATT&CK dilakukan oleh `attack_pre.py` sesuai alur ingest yang digunakan. Dataset sumber dan versinya perlu dicatat agar pembaruan dapat direproduksi.

### 15.2 D3FEND

Urutan umum:

```bash
python scripts/ingest_d3fend.py
python scripts/embed_d3fend.py
python scripts/sync_d3fend_to_neo4j.py
```

Preprocessing ontology dilakukan oleh `d3fend_pre.py`.

### 15.3 Mapping ATT&CK–D3FEND

Setelah node ATT&CK dan D3FEND tersedia di Neo4j, jalankan:

```bash
python scripts/sync_attack_d3fend_mappings.py
```

Node framework harus disinkronkan sebelum edge `MAPPED_TO` dibuat.

### 15.4 Playbook

Runtime pipeline mengakses tabel `attack_playbooks`. Proses import/update data playbook harus mengikuti mekanisme ingest yang tersedia pada repository dan schema aktif. Jangan menganggap playbook otomatis tersedia hanya karena ATT&CK dan D3FEND telah di-ingest.

## 16. Pengujian dan verifikasi

### 16.1 Pengujian retrieval

Dokumentasi sebelumnya mencatat script pengujian retrieval berikut:

```bash
python scripts/search_knowledge.py \
  "LSASS memory dumping T1003.001" \
  --framework attack \
  --mode hybrid \
  -k 10
```

### 16.2 Pengujian alert

```bash
python scripts/test_alert_retrieval.py path/to/alert.json -k 10
```

Pengujian tersebut memvalidasi retrieval berbasis file alert, bukan keseluruhan alur penerimaan alert dan integrasi Limit.

### 16.3 Menjalankan pipeline secara langsung

CLI pada `app/rag_pipeline.py` menyediakan opsi berikut:

- `--alert`: path file JSON alert;
- `-k`: jumlah maksimum kandidat ATT&CK;
- `--model`: model Ollama;
- `--base-url`: base URL Ollama;
- `--no-cache`: melewati cache satu jam.

Contoh pengujian tanpa cache:

```bash
python -m app.rag_pipeline --alert data/alerts/sample.json -k 3 --no-cache
```

Nama file alert contoh harus disesuaikan dengan file yang tersedia pada repository.

### 16.4 Output pengujian

Implementasi CLI terbaru menyimpan artefak laporan, evidence, dan metadata di `data/reports/` dengan pola nama:

```text
hybrid_rag_<timestamp>.md
hybrid_rag_<timestamp>_evidence.json
hybrid_rag_<timestamp>_metadata.json
```

Metadata membantu memeriksa model, waktu, jumlah kandidat, status cache, fingerprint, dan keputusan triage.

### 16.5 Verifikasi database dan service

Periksa container:

```bash
docker compose ps
```

Periksa koneksi PostgreSQL menggunakan `pg_isready` atau klien PostgreSQL. Periksa Neo4j melalui port HTTP/Bolt yang dipetakan. Periksa Ollama dari host dan pastikan model embedding/chat yang dipilih tersedia.

## 17. Timing dan kinerja

### 17.1 Pengukuran pipeline

`app/timing.py` mengukur tahap pipeline dengan `time.perf_counter()`. Pada implementasi terbaru, inferensi LLM mencakup relevance assessment dan report generation dalam satu tahap, bukan dua pemanggilan LLM yang terpisah.

### 17.2 Dampak cache

- Cache hit melewati retrieval dan pemanggilan LLM, lalu melakukan hydration terhadap laporan template.
- Cache miss menjalankan retrieval, satu inferensi LLM, post-processing, dan penyimpanan template.
- Cache bypass menjalankan retrieval dan inferensi tanpa membaca/menulis cache berdasarkan fingerprint.

Perbandingan benchmark harus memisahkan hasil cache hit, cache miss, dan `--no-cache`; mencampurnya akan menghasilkan angka yang tidak sebanding.

### 17.3 Faktor yang memengaruhi durasi

- jumlah dan panjang kandidat retrieval;
- kompleksitas prompt dan panjang log;
- model chat dan parameter inferensi;
- performa CPU/GPU dan memori host;
- latency Ollama;
- latency PostgreSQL dan Neo4j;
- status cache;
- waktu pengiriman hasil ke sistem integrasi.

Angka benchmark lama yang mencatat dua tahap LLM terpisah tidak lagi mewakili desain satu inferensi terbaru. Gunakan hasil timing aktual dari versi pipeline yang sedang diuji.

## 18. Troubleshooting

### 18.1 `docker compose` tidak dikenali

Pastikan plugin Docker Compose tersedia pada host. Keberadaan Docker Engine saja tidak selalu berarti perintah `docker compose` telah terpasang. Periksa:

```bash
docker --version
docker compose version
```

Jika perintah kedua gagal, pasang/aktifkan Docker Compose plugin sesuai metode instalasi Docker pada distribusi Linux yang digunakan.

### 18.2 PostgreSQL tidak dapat diakses

```bash
docker compose ps postgres
docker compose logs --tail=100 postgres
```

Pastikan port host `5433` tidak bentrok, `POSTGRES_PASSWORD` tersedia, dan healthcheck `pg_isready` berhasil.

### 18.3 Neo4j tidak dapat diakses

```bash
docker compose logs --tail=100 neo4j
```

Periksa `NEO4J_PASSWORD`, port host `7688` untuk Bolt dan `7475` untuk HTTP/Browser, serta URI yang digunakan aplikasi.

### 18.4 Ollama tidak merespons

Pastikan Ollama berjalan pada host, bukan diasumsikan berjalan dalam container app. Periksa URL Ollama dan model yang dikonfigurasi. Karena app memakai host networking, pastikan alamat loopback yang dipakai memang sesuai dengan proses pada host.

### 18.5 Retrieval ATT&CK kosong

Periksa item knowledge, embedding, model embedding, filter framework, query, dan koneksi PostgreSQL. Jalankan CLI `search_knowledge.py` untuk memisahkan masalah retrieval dari pipeline LLM.

### 18.6 D3FEND mapping kosong

Pastikan node `AttackItem` dan `D3FENDItem` telah disinkronkan dan edge `MAPPED_TO` tersedia. Pastikan ID teknik yang diteruskan ke graph sesuai dengan `external_id` pada Neo4j.

### 18.7 Playbook retrieval gagal

Periksa koneksi database playbook, ketersediaan tabel `attack_playbooks`, embedding playbook, dan model embedding. Kode runtime menangani exception retrieval playbook dengan warning dan melanjutkan pipeline tanpa hasil playbook.

### 18.8 Cache tidak menghasilkan hit

Periksa apakah fingerprint dibentuk atau dinonaktifkan. Cache memang dapat dilewati jika threat intelligence enriched, repeat-step IP tracker aktif, atau bukti perilaku tidak memadai. Pastikan record belum kedaluwarsa dan model/triage key sesuai.

### 18.9 Hasil MITRE tidak muncul pada alert CVE

Untuk vulnerability-detector tanpa bukti eksploitasi, filter kandidat dan prompt dapat mencegah sub-technique ATT&CK dinyatakan relevan. Ini merupakan guardrail agar temuan kerentanan tidak otomatis dianggap sebagai eksploitasi.

### 18.10 Hasil tidak tampil pada Limit

Pisahkan troubleshooting pipeline analisis dari jalur integrasi eksternal. Pastikan laporan berhasil dihasilkan, komponen pengiriman hasil aktif, koneksi ke VM Redis tersedia, dan integrasi Redis–Limit pada VM terkait berjalan. Detail key/channel Redis dan proses konsumsi Limit perlu diperiksa pada source integrasi di VM tersebut.

## 19. Struktur direktori proyek

Berikut struktur logis yang dirangkum dari dokumentasi sebelumnya dan file yang telah dikonfirmasi. Ini bukan inventaris seluruh file runtime.

```text
cyber-rag/
├── app/
│   ├── api/
│   │   └── main.py
│   ├── prompts/
│   │   ├── loader.py
│   │   └── promptsid.md
│   ├── workers/
│   │   ├── alert_receiver.py
│   │   ├── alert_worker.py
│   │   ├── pipeline_worker.py
│   │   └── result_sender.py
│   ├── cache.py
│   ├── config.py
│   ├── graph_retriever.py
│   ├── ip_tracker.py
│   ├── rag_pipeline.py
│   ├── report_generator.py
│   ├── retriever.py
│   └── timing.py
├── data/
│   ├── ar_diagram.svg
│   ├── frameworks/
│   │   ├── attack/
│   │   └── d3fend/
│   ├── alerts/
│   └── reports/
├── docker/
│   └── schema.sql
├── scripts/
│   ├── attack_pre.py
│   ├── d3fend_pre.py
│   ├── embed_attack.py
│   ├── embed_d3fend.py
│   ├── graph_rangking.py
│   ├── ingest_attack.py
│   ├── ingest_d3fend.py
│   ├── search_knowledge.py
│   ├── sync_attack_d3fend_mappings.py
│   ├── sync_attack_to_neo4j.py
│   ├── sync_d3fend_to_neo4j.py
│   ├── test_alert_retrieval.py
│   └── test_semantic_lookup.py
├── tests/
├── wheelhouse/
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
└── README.md
```

Folder seperti `gui`, `code-editor`/`code_editor`, `backup`, `backups`, dan `venv` tidak didokumentasikan sebagai komponen runtime utama.

## 20. Inventaris file update yang diperiksa

File berikut merupakan bagian source yang secara eksplisit ditampilkan pada `newest-update.md` dan menjadi dasar pembaruan dokumentasi ini:

| File | Area pembaruan |
|---|---|
| `app/rag_pipeline.py` | Deterministic triage, playbook retrieval, ATT&CK/D3FEND retrieval, single-call LLM, cache integration, CLI, output artifacts |
| `app/cache.py` | Entity extraction, behavioral fingerprint, report templatization/hydration, PostgreSQL cache satu jam |
| `app/report_generator.py` | Prompt context, compact candidates, vulnerability-only guardrail, sanitasi laporan, normalisasi MITRE, Ollama call |
| `app/ip_tracker.py` | Pelacakan IP sumber/tujuan, retention 14 hari, severity step |
| `app/prompts/promptsid.md` | Prompt utama tunggal, relevance assessment internal, evidence-first reasoning, triage, format laporan |

Komponen lain yang tercantum pada dokumentasi lama dipertahankan sebagai konteks sistem. Bagian tersebut perlu diverifikasi ulang jika source code modul terkait berubah di luar file update yang diberikan.

## 21. Lisensi dan sumber knowledge

Penggunaan, penyimpanan, modifikasi, dan redistribusi dataset MITRE ATT&CK, MITRE D3FEND, serta koleksi playbook harus mengikuti lisensi dan ketentuan atribusi masing-masing sumber. Catat versi dataset, URL sumber, tanggal ingest, dan perubahan schema ketika memperbarui knowledge base.

---

*Dokumen ini menggambarkan implementasi berdasarkan source dan konfigurasi yang tersedia pada saat pembaruan. Nilai rahasia, credential, alamat sensitif, dan detail internal yang tidak diperlukan tidak dicantumkan. Untuk perubahan implementasi berikutnya, perbarui dokumentasi dengan merujuk langsung ke file sumber terkait.*
