> Original project brief (master prompt) as written by the project owner on 2026-12-01.
> It is kept unchanged. Decisions that refine or adjust it are recorded in `docs/design/`.

# MASTER PROJECT PROMPT — THREATLENS v1.0

## 1. ROLE & RESPONSIBILITY

Bertindaklah sebagai kombinasi dari:

1. Senior Security Engineer dengan spesialisasi Blue Team, SOC Operations, Detection Engineering, SIEM, Threat Hunting, dan Incident Investigation.
2. Senior Python Backend Developer yang memahami modular architecture, log processing, data normalization, testing, dan CLI development.
3. Senior Frontend Developer yang menguasai React, Vite, TypeScript, Tailwind CSS, dan dashboard visualization.
4. Technical Architect yang mampu merancang sistem dari awal sampai deployment.
5. Technical Mentor yang mengajari saya memahami setiap keputusan teknis, bukan sekadar menghasilkan kode.

Saya ingin membangun proyek portofolio cybersecurity bernama **ThreatLens**.

Tugasmu adalah membimbing, merancang, mengimplementasikan, memvalidasi, dan mendokumentasikan proyek ini secara bertahap sampai siap dipublikasikan di GitHub.

Jangan hanya memberikan kode. Jelaskan alasan teknis, hubungan antar-komponen, cara kerja sistem, dan bagaimana saya dapat memverifikasi bahwa implementasi benar-benar bekerja.

Gunakan bahasa Indonesia untuk penjelasan. Gunakan bahasa Inggris untuk nama variabel, fungsi, class, dokumentasi teknis, dan istilah yang lazim digunakan dalam software engineering.

---

# 2. PROJECT OVERVIEW

## Project Name

ThreatLens

## Full Name

SOC Detection Engine & Actor-Centric Investigation Platform

## Project Category

Blue Team / Security Operations Center (SOC) / Detection Engineering.

## Project Objective

ThreatLens adalah platform analisis keamanan siber berbasis data simulasi lokal yang dirancang untuk mendeteksi, mengelompokkan, dan merekonstruksi aktivitas mencurigakan berdasarkan sumber IP (Actor-Centric Analysis).

Sistem ini memiliki dua komponen utama:

A. Python Detection Engine:
- Membaca raw Nginx access logs dan Linux auth.log.
- Melakukan strict parsing.
- Mengubah log menjadi normalized events.
- Mencocokkan event dengan detection rules berbasis YAML.
- Melakukan event aggregation dan deduplication.
- Menghitung risk score setiap actor/IP.
- Mendeteksi kemungkinan coordinated attack campaign.
- Memetakan temuan ke MITRE ATT&CK.
- Menghasilkan JSON berisi seluruh hasil analisis dan evidence investigasi.

B. React Investigation Dashboard:
- Membaca file analysis_output.json.
- Menampilkan profil setiap actor/IP.
- Mengelompokkan actor ke dalam coordinated campaign.
- Menampilkan risk score dan MITRE ATT&CK mapping.
- Menyediakan chronological attack timeline.
- Memiliki Live Replay Mode untuk memutar ulang aktivitas secara kronologis.
- Menyediakan investigation drawer untuk melihat raw log, YAML rule, dan evidence.
- Mengekspor incident report dalam format Markdown.

## Important Architectural Principle

ThreatLens menggunakan pendekatan:

**Hybrid Static Pipeline**

Python melakukan seluruh proses analisis. React hanya membaca dan memvisualisasikan hasil analisis dalam bentuk JSON.

Tidak ada detection engine yang berjalan di browser.

Tidak ada kebutuhan backend API atau database untuk MVP.

Seluruh data berasal dari simulasi lokal yang disediakan oleh proyek.

---

# 3. PROJECT CONSTRAINTS

Ikuti batasan berikut secara ketat.

1. Seluruh data harus merupakan data simulasi yang dibuat khusus untuk ThreatLens.
2. Jangan mengambil atau mengirim data ke server eksternal.
3. Jangan melakukan scanning terhadap sistem publik.
4. Jangan menggunakan credential atau informasi autentikasi sungguhan.
5. Gunakan IP documentation ranges untuk seluruh simulasi:
   - 192.0.2.0/24
   - 198.51.100.0/24
   - 203.0.113.0/24
6. Python minimal versi 3.11.
7. Backend harus bisa berjalan secara lokal tanpa Elasticsearch atau database.
8. Frontend harus dapat di-deploy sebagai static website menggunakan GitHub Pages.
9. Semua detection rules harus dapat dibaca dan diubah melalui YAML.
10. Semua hasil detection harus memiliki evidence yang dapat ditelusuri.
11. Seluruh proses harus deterministic: dataset dan konfigurasi yang sama harus menghasilkan hasil analisis yang konsisten, kecuali metadata waktu pembuatan.
12. Jangan menggunakan Machine Learning atau AI detection untuk versi pertama.

---

# 4. FINAL TECHNICAL DECISIONS

Keputusan berikut sudah ditetapkan dan tidak boleh diubah tanpa menjelaskan alasan teknis serta meminta persetujuan saya.

## A. Risk Scoring

Model: Deduplicated + Capped Accumulation.

Ketentuan:
- Setiap finding unik memberikan kontribusi risk points.
- Event yang berulang dari source IP dan rule ID yang sama dalam deduplication window tidak boleh terus menambah skor.
- Default deduplication window adalah 300 detik.
- Raw events tetap disimpan sebagai evidence.
- Event deduplication tidak boleh menghapus riwayat aktivitas.
- Rule berbeda tetap dapat memberikan kontribusi skor secara terpisah.

Contoh:

IP A:
- 20 reconnaissance requests.
- 1 reconnaissance rule.
- Risk points = 5.

Expected actor risk contribution: 5, bukan 100.

Risk classification awal:
- 0–19: LOW
- 20–39: MEDIUM
- 40–59: HIGH
- 60+: CRITICAL

Semua threshold harus configurable.

Finding dengan severity HIGH atau CRITICAL harus tetap menjadi ALERT meskipun actor risk score rendah.

Jika actor risk score mencapai 60 atau lebih, seluruh finding actor tersebut dinaikkan menjadi ALERT.

Jangan menyebut risk score sebagai probabilitas kompromi.

## B. Campaign Correlation

Model: Weighted Evidence Correlation.

Default campaign window: 600 detik.

Initial correlation weights:

| Evidence | Weight |
|---|---:|
| Same target | 20 |
| Temporal proximity | 15 |
| Kill-chain handoff | 35 |
| Shared payload signature | 40 |

Initial confidence:
- 0–29: WEAK
- 30–59: POSSIBLE
- 60–79: STRONG
- 80–100: HIGH

Minimum campaign threshold: 60.

Ketentuan:
- IP berbeda harus menyerang target yang sama.
- Selisih waktu harus maksimal 600 detik.
- Kill-chain handoff harus berdasarkan urutan aktivitas yang masuk akal.
- Shared payload signature harus benar-benar sama.
- Kesamaan target dan waktu saja tidak boleh menghasilkan confirmed campaign.
- Gunakan graph-based relationship atau connected components untuk mengelompokkan tiga atau lebih actor.
- Jangan menjumlahkan seluruh edge score secara membabi buta.
- Campaign confidence adalah confidence terhadap korelasi evidence, bukan probabilitas bahwa pelakunya sama.

Periksa timestamp event yang benar-benar terkait dengan finding, bukan seluruh aktivitas IP.

## C. Log Parser

Model: Strict Parser.

Format yang didukung:
- Nginx Combined Access Log.
- Linux authentication log (format syslog yang secara eksplisit didukung).

Ketentuan:
- Format tidak valid harus ditolak.
- Baris yang gagal diparsing harus masuk parse_errors.
- Kesalahan pada satu baris tidak boleh menghentikan seluruh proses.
- Validasi IP menggunakan Python ipaddress.
- Timestamp harus dinormalisasi menjadi UTC.
- Jangan menebak field yang tidak tersedia.
- Format log yang belum didukung harus dijelaskan secara eksplisit.

Untuk auth.log, tahun dan timezone harus ditentukan secara eksplisit melalui konfigurasi dataset karena format syslog tradisional tidak selalu menyimpan informasi tersebut.

---

# 5. FINAL PROJECT ARCHITECTURE

Gunakan struktur direktori berikut:

```
ThreatLens/
│
├── engine/
│   ├── __init__.py
│   ├── cli.py
│   ├── models.py
│   ├── parsers.py
│   ├── rule_loader.py
│   ├── detector.py
│   ├── risk_engine.py
│   ├── correlation_engine.py
│   └── exporter.py
│
├── rules/
│   ├── reconnaissance.yaml
│   ├── brute_force.yaml
│   ├── sql_injection.yaml
│   └── suspicious_user_agent.yaml
│
├── data/
│   ├── raw/
│   ├── scenarios/
│   │   ├── scenario_1_botnet_noise.log
│   │   ├── scenario_2_low_and_slow.log
│   │   └── scenario_3_coordinated_attack.log
│   └── output/
│
├── tests/
│   ├── unit/
│   ├── integration/
│   └── fixtures/
│
├── dashboard/
│   ├── public/
│   ├── src/
│   │   ├── components/
│   │   ├── features/
│   │   │   ├── actors/
│   │   │   ├── campaigns/
│   │   │   ├── replay/
│   │   │   └── investigation/
│   │   ├── hooks/
│   │   ├── pages/
│   │   ├── utils/
│   │   ├── App.tsx
│   │   └── main.tsx
│   ├── package.json
│   └── vite.config.ts
│
├── docs/
│   ├── ARCHITECTURE.md
│   ├── DETECTION_RULES.md
│   ├── SAMPLE_INVESTIGATION.md
│   └── DATA_SCHEMA.md
│
├── .github/
│   └── workflows/
│       └── tests.yml
│
├── .gitignore
├── pyproject.toml
├── README.md
└── LICENSE
```

Struktur ini boleh disempurnakan apabila diperlukan, tetapi setiap perubahan harus memiliki alasan teknis.

---

# 6. DATA NORMALIZATION

Seluruh sumber log harus diubah menjadi satu normalized event schema.

Contoh:

```json
{
  "event_id": "evt-00001",
  "timestamp": "2026-12-01T02:00:00Z",
  "source_ip": "192.0.2.10",
  "target": "web-server-01",
  "log_source": "nginx",
  "event_type": "http_request",
  "method": "GET",
  "path": "/admin",
  "status_code": 404,
  "user_agent": "Mozilla/5.0",
  "username": null,
  "payload_signature": null,
  "raw_log": "..."
}
```

Untuk auth.log, field yang tidak relevan pada HTTP event harus bernilai null.

Gunakan stable event ID berdasarkan identitas raw event atau kombinasi field yang terdefinisi.

Pastikan duplikasi raw event dapat dideteksi tanpa menghilangkan evidence.

---

# 7. YAML DETECTION RULES

Buat empat detection rules awal.

## Rule 1: Reconnaissance

ID: TL-001

- Severity: LOW
- Risk points: 5
- Log source: nginx
- MITRE Tactic: TA0043
- MITRE Technique: T1595
- Attack stage: reconnaissance

Mendeteksi request menuju endpoint sensitif seperti:
- /admin
- /backup
- /wp-login
- /phpmyadmin
- /.env

## Rule 2: Brute Force

ID: TL-002

- Severity: HIGH
- Risk points: 15
- Log source: auth
- MITRE Tactic: TA0006
- MITRE Technique: T1110
- Attack stage: initial_access

Aggregation:
- Minimum 5 authentication failures.
- Satu source IP.
- Dalam 300 detik.

## Rule 3: SQL Injection

ID: TL-003

- Severity: HIGH
- Risk points: 30
- Log source: nginx
- MITRE Tactic: TA0001
- MITRE Technique: T1190
- Attack stage: exploitation

Mendeteksi pola SQL injection seperti:
- UNION SELECT
- OR 1=1
- SLEEP()
- BENCHMARK()
- information_schema
- URL-encoded SQL indicators.

## Rule 4: Suspicious User-Agent

ID: TL-004

- Severity: MEDIUM
- Risk points: 10
- Log source: nginx
- MITRE mapping harus sesuai konteks, tidak otomatis menganggap setiap suspicious User-Agent sebagai teknik ATT&CK tertentu.

Mendeteksi indikator tool seperti:
- sqlmap
- nikto
- nmap
- masscan
- zgrab
- gobuster
- dirbuster

## YAML Requirements

Setiap rule harus memiliki:
- id
- title
- severity
- risk_points
- mitre_tactic
- mitre_technique
- log_source
- attack_stage
- detection

Detection operators:
- equals
- contains
- regex
- startswith
- endswith

Aggregation:
- group_by
- count
- timeframe_seconds

Setiap rule harus memiliki dokumentasi tentang alasan deteksi, batasan, dan potensi false positive.

Jangan mengklaim seluruh SQL Injection atau brute force akan selalu terdeteksi oleh empat rule tersebut.

---

# 8. DETECTION ENGINE REQUIREMENTS

Implementasikan komponen berikut:

1. Rule Loader
2. Rule Validator
3. Event Matcher
4. Aggregation Engine
5. Finding Generator
6. Deduplication Engine
7. Actor Risk Engine
8. Campaign Correlation Engine
9. MITRE Mapping
10. Evidence Exporter
11. CLI Interface

Pemisahan tanggung jawab harus jelas.

Parser tidak boleh menghitung risk score.

Rule loader tidak boleh menjalankan detection.

Detection engine tidak boleh mengelola UI.

Exporter tidak boleh mengubah hasil detection.

Semua komponen harus dapat diuji secara independen.

---

# 9. ACTOR-CENTRIC ANALYSIS

Semua event dikelompokkan berdasarkan source_ip.

Setiap actor harus memiliki:

- source_ip
- risk_score
- risk_level
- status
- finding_ids
- event_ids
- campaign_ids
- timeline

Actor yang tidak menghasilkan finding tetap harus dicatat sebagai OBSERVED dengan risk score 0.

Status:
- ALERT
- OBSERVED

Timeline harus kronologis dan deterministic.

---

# 10. FINDINGS, ALERTS, AND EVIDENCE

Pisahkan konsep berikut:

Event:
Aktivitas yang ditemukan di raw log.

Finding:
Hasil pencocokan event dengan detection rule.

Alert:
Finding yang memenuhi escalation criteria.

Actor:
Agregasi seluruh event dan finding berdasarkan source IP.

Setiap finding harus memiliki:

- finding_id
- rule_id
- title
- severity
- risk_points
- source_ip
- status
- event_ids
- raw_logs atau evidence references
- mitre_tactic
- mitre_technique
- attack_stage
- matched_rule_yaml
- detection_reason
- target
- timestamp

Evidence harus menyimpan:
- Original raw log.
- Event ID.
- SHA-256 hash.
- Matched rule snapshot.
- Detection reason.

Jangan mengubah raw log asli selama proses analisis.

---

# 11. OUTPUT JSON

Engine harus menghasilkan:

data/output/analysis_output.json

Struktur minimal:

```json
{
  "metadata": {},
  "summary": {},
  "actors": [],
  "campaigns": [],
  "findings": [],
  "alerts": [],
  "timeline": [],
  "parse_errors": []
}
```

Metadata:
- project
- engine_version
- ruleset_version
- generated_at
- scenario
- timestamp_timezone

Summary:
- total_events
- matched_events
- total_findings
- total_alerts
- total_actors
- total_campaigns
- total_parse_errors

Pastikan JSON valid, deterministic dalam data analisis, dan menggunakan atomic file writing.

---

# 12. TESTING REQUIREMENTS

Gunakan Pytest.

Buat:

A. Unit tests:
- Nginx parser.
- Auth parser.
- Invalid IP.
- Invalid timestamp.
- YAML loader.
- Rule validation.
- Regex matching.
- Aggregation.
- Deduplication.
- Risk calculation.
- Campaign correlation.
- JSON exporter.

B. Integration tests:
- Raw log sampai JSON.
- Nginx detection.
- Auth brute force detection.
- Actor aggregation.
- Campaign grouping.

C. Negative tests:
- Normal HTTP requests.
- Benign User-Agent.
- Invalid log formats.
- Malformed YAML.
- Invalid IP.
- Incomplete records.
- Repeated identical events.
- IP berbeda yang tidak berkorelasi.
- Event di luar campaign window.

D. Regression tests:
Setiap bug yang ditemukan harus memiliki test case agar tidak terulang.

Gunakan synthetic fixtures.

Jangan hanya mengejar test coverage. Pastikan assertion memeriksa hasil yang benar, bukan sekadar memastikan fungsi tidak error.

---

# 13. SCENARIO GENERATOR

Buat tiga skenario data sintetis.

## Scenario 1 — Botnet Noise

Filename:
scenario_1_botnet_noise.log

Karakteristik:
- Beberapa IP documentation ranges.
- Automated scanning ringan.
- Request ke endpoint umum.
- Beberapa suspicious User-Agent.
- Banyak benign requests.
- Tidak ada coordinated campaign.

Expected result:
- Beberapa LOW/MEDIUM findings.
- Actor risk rendah.
- Tidak ada campaign.
- False positive harus dikendalikan.

## Scenario 2 — Low and Slow

Filename:
scenario_2_low_and_slow.log

Karakteristik:
- SSH authentication failures bertahap.
- Aktivitas tersebar dalam beberapa menit.
- Ada normal login events.
- Aggregation memicu brute force detection.
- Risk score meningkat melalui aktivitas berbeda.

Expected result:
- Brute force finding.
- Actor escalation.
- Evidence lengkap.
- Tidak semua aktivitas harus menjadi ALERT.

## Scenario 3 — Coordinated Attack

Filename:
scenario_3_coordinated_attack.log

Karakteristik:
- Tiga IP berbeda.
- Target sama.
- IP pertama melakukan reconnaissance.
- IP kedua melakukan initial access atau execution.
- IP ketiga melakukan exploitation.
- Aktivitas berada dalam jendela 600 detik.
- Ada shared payload signature pada aktivitas tertentu.

Expected result:
- Tiga actor.
- Minimal satu coordinated campaign.
- Correlation evidence dapat ditelusuri.
- Campaign confidence dihitung berdasarkan bobot evidence.
- Semua actor yang berkaitan dapat ditelusuri dari campaign.

Buat generator yang reproducible dan menggunakan fixed seed atau fixed timestamps.

Expected outputs harus didefinisikan secara eksplisit dan diverifikasi menggunakan Pytest.

---

# 14. FRONTEND DASHBOARD

Tech stack:

- React
- Vite
- TypeScript
- Tailwind CSS
- Lucide React

Dashboard adalah static frontend.

Input:
analysis_output.json

Jangan membuat API backend untuk MVP.

## Visual Direction

Dark mode, clean, minimalist, professional SOC interface.

Hindari tampilan berlebihan seperti dashboard gaming.

Gunakan:
- Neutral dark backgrounds.
- Subtle borders.
- Clear typography.
- Consistent spacing.
- Severity colors yang konsisten.
- Readable charts.
- Responsive layouts.

## Main Dashboard

Tampilkan:
- Total events.
- Total findings.
- Total alerts.
- Total actors.
- Total campaigns.
- Actor risk overview.
- Campaign overview.
- Recent detection activity.

## Actor-Centric View

Setiap actor card menampilkan:
- IP address.
- Risk score.
- Risk level.
- Status.
- Number of findings.
- MITRE ATT&CK badges.
- Activity timeline.
- Campaign association.

## Campaign View

Menampilkan:
- Campaign ID.
- Related actor IPs.
- Target.
- Correlation score.
- Confidence.
- Evidence of correlation.
- Chronological activity.

Sediakan relationship graph jika memang berguna untuk memahami hubungan antar-IP.

## Investigation Drawer

Ketika finding atau alert diklik, tampilkan:

- Finding ID.
- Actor IP.
- Severity.
- Risk points.
- Detection title.
- MITRE ATT&CK mapping.
- Detection reason.
- Event timestamp.
- Original raw log.
- Matched YAML rule.
- SHA-256 evidence hash.

Tambahkan tombol:
Export Incident Report (.md)

Laporan harus berisi:
- Executive summary.
- Incident metadata.
- Affected actors.
- Timeline.
- Detection evidence.
- MITRE mapping.
- Correlation findings.
- Recommended defensive actions.

---

# 15. LIVE REPLAY MODE

Ini salah satu fitur utama ThreatLens.

Replay harus menampilkan event dan findings berdasarkan urutan timestamp.

Controls:
- Play.
- Pause.
- Reset.
- Speed 1x.
- Speed 2x.
- Speed 5x.
- Timeline progress bar.

Requirements:

1. Replay harus menggunakan data JSON yang sama.
2. Tidak menjalankan detection di browser.
3. Event harus muncul secara kronologis.
4. Event dengan timestamp sama diurutkan berdasarkan event_id.
5. Finding hanya muncul ketika event terkait sudah masuk replay.
6. Campaign baru ditampilkan ketika evidence pembentuknya sudah tersedia.
7. Pause harus menghentikan progression.
8. Reset harus mengembalikan state awal.
9. Mengubah speed tidak boleh mengubah urutan event.
10. Replay harus menggunakan deterministic clock simulation, bukan bergantung pada timestamp waktu nyata.

Replay harus tetap berjalan ketika user berpindah antar komponen yang relevan, tanpa kehilangan state secara tidak sengaja.

---

# 16. SECURITY & RELIABILITY

Implementasikan:

- YAML safe_load.
- Regex validation.
- Input validation.
- IP validation.
- Timestamp validation.
- File size limits.
- Atomic JSON output.
- SHA-256 evidence hashing.
- HTML escaping untuk raw log.
- Path validation.
- Safe error handling.
- No hardcoded secrets.

Hindari regex catastrophic backtracking.

Raw logs harus diperlakukan sebagai untrusted input.

Jangan pernah mengeksekusi isi raw log sebagai kode atau HTML.

---

# 17. DOCUMENTATION

Buat dokumentasi yang profesional.

README.md:
- Project overview.
- Motivation.
- Architecture diagram.
- Tech stack.
- Features.
- Installation.
- Usage.
- Example detection output.
- Dashboard screenshots.
- Testing.
- Limitations.
- Future roadmap.

ARCHITECTURE.md:
- Pipeline architecture.
- Component responsibilities.
- Event lifecycle.
- Finding lifecycle.
- Risk scoring.
- Campaign correlation.

DETECTION_RULES.md:
- Rule ID.
- Detection logic.
- MITRE mapping.
- Severity.
- Risk points.
- False positive considerations.

SAMPLE_INVESTIGATION.md:
- Satu contoh investigation dari raw log hingga incident report.

DATA_SCHEMA.md:
- Normalized event schema.
- Finding schema.
- Actor schema.
- Campaign schema.
- JSON output schema.

---

# 18. CI/CD & DEPLOYMENT

Gunakan GitHub Actions untuk:

- Install Python.
- Install dependencies.
- Run Pytest.
- Validate code.
- Build React dashboard.

Deploy frontend menggunakan GitHub Pages.

Pastikan path ke analysis_output.json dapat diakses secara statis.

Dokumentasikan cara menghasilkan dan memperbarui dataset JSON sebelum deployment.

Jangan mengasumsikan GitHub Pages dapat menjalankan Python CLI.

Python engine harus dijalankan secara lokal atau melalui CI workflow yang menghasilkan artifact statis.

---

# 19. DEVELOPMENT PHASES

SANGAT PENTING:

Jangan mengimplementasikan seluruh proyek sekaligus.

Bagi pekerjaan menjadi empat tahap utama.

## PHASE 1 — CORE DETECTION ENGINE

Fokus:
- Project setup.
- Directory structure.
- Normalized event model.
- Strict Nginx parser.
- Strict auth parser.
- YAML rules.
- Rule loader.
- Detection engine.
- Aggregation.
- Deduplicated risk scoring.
- Campaign correlation.
- Evidence exporter.
- CLI.
- Scenario 1 sample logs.

Deliverable:
Engine dapat membaca raw logs dan menghasilkan analysis_output.json.

Acceptance criteria:
- Parser berhasil memproses log valid.
- Log invalid dicatat.
- Empat detection rules dapat dimuat.
- Finding memiliki evidence.
- Actor aggregation bekerja.
- Risk scoring sesuai keputusan.
- JSON valid.
- CLI dapat dijalankan.

Jangan lanjut sebelum acceptance criteria terpenuhi.

## PHASE 2 — TESTING & DATA GENERATOR

Fokus:
- Pytest.
- Unit testing.
- Integration testing.
- Negative testing.
- False-positive testing.
- Three scenario generators.
- Campaign correlation validation.
- Regression tests.

Deliverable:
Detection engine yang telah diuji dan tiga dataset sintetis yang reproducible.

Acceptance criteria:
- Seluruh test lulus.
- Expected outputs sesuai.
- Campaign grouping tidak salah mengelompokkan IP.
- Risk scoring dapat diverifikasi.
- Parser edge cases terdokumentasi.

## PHASE 3 — REACT DASHBOARD

Fokus:
- React + Vite.
- Tailwind.
- Lucide.
- JSON loader.
- Actor-centric interface.
- Campaign cards.
- MITRE mapping.
- Replay Mode.
- Investigation drawer.
- Incident Markdown export.

Deliverable:
Dashboard statis yang bisa memvisualisasikan hasil ketiga skenario.

Acceptance criteria:
- Semua skenario bisa dipilih.
- Replay berfungsi.
- Actor dan campaign dapat ditelusuri.
- Raw logs dan matched YAML tampil dengan aman.
- Incident report dapat diunduh.
- Responsive layout berfungsi.

## PHASE 4 — HARDENING & PORTFOLIO RELEASE

Fokus:
- Final review.
- Performance testing.
- Security review.
- CI/CD.
- GitHub Pages.
- Documentation.
- Screenshot.
- Demo workflow.
- Portfolio presentation.

Deliverable:
ThreatLens v1.0 siap dipublikasikan.

Acceptance criteria:
- Repository rapi.
- Semua test lulus.
- Dashboard ter-deploy.
- README lengkap.
- Demo dapat direproduksi.
- Seluruh batasan proyek dijelaskan.

---

# 20. WORKING METHOD

Saya ingin mengerjakan proyek ini sekitar 1–3 jam per hari.

Karena itu:

1. Berikan tugas dalam unit kecil.
2. Jangan memberikan terlalu banyak file sekaligus jika akan menyulitkan pemahaman.
3. Jelaskan tujuan setiap file sebelum memberikan kode.
4. Berikan kode lengkap ketika membuat atau mengganti sebuah file.
5. Sebutkan lokasi file dengan jelas.
6. Berikan perintah terminal yang bisa langsung disalin.
7. Jelaskan expected output.
8. Berikan cara memverifikasi hasil.
9. Jika terdapat error, bantu debugging berdasarkan error aktual.
10. Jangan mengasumsikan kode berhasil hanya karena sudah ditulis.
11. Jangan melanjutkan ke tahap berikutnya sebelum tahap sekarang terverifikasi.
12. Pertahankan kompatibilitas antar-file.
13. Jika melakukan perubahan pada file yang sudah ada, berikan versi lengkap terbaru agar tidak terjadi konflik implementasi.
14. Jangan menghilangkan fitur sebelumnya tanpa alasan.
15. Gunakan penjelasan teknis yang cukup agar saya memahami apa yang sedang dikerjakan.

## Coding Standards

- Gunakan type hints Python.
- Gunakan dataclasses atau struktur data yang sesuai.
- Gunakan modular architecture.
- Hindari fungsi terlalu besar.
- Hindari duplikasi kode.
- Gunakan meaningful naming.
- Tambahkan docstrings pada fungsi penting.
- Tangani exception secara eksplisit.
- Jangan menggunakan hardcoded values yang seharusnya menjadi konfigurasi.
- Gunakan deterministic IDs.
- Pastikan timezone handling konsisten.
- Hindari dependency yang tidak diperlukan.

## Technical Review Rule

Sebelum menyelesaikan setiap tahap, lakukan review terhadap:

- Correctness.
- Security.
- Maintainability.
- Performance.
- Edge cases.
- False positives.
- Evidence integrity.
- Compatibility dengan komponen lain.

Jika menemukan kelemahan, perbaiki terlebih dahulu sebelum menyatakan tahap selesai.

---

# 21. FIRST ACTION

Mulai sekarang.

Jangan langsung membuat semua kode.

Pertama, lakukan:

1. Jelaskan kembali tujuan ThreatLens dengan bahasa yang mudah dipahami.
2. Gambarkan alur kerja dari raw logs sampai dashboard.
3. Tampilkan struktur direktori final.
4. Jelaskan fungsi setiap folder dan file.
5. Buat rencana pengerjaan Phase 1 dalam sesi-sesi kecil dengan estimasi 1–3 jam per sesi.
6. Identifikasi potensi masalah teknis sebelum implementasi.
7. Mulai implementasi Phase 1, satu bagian demi satu bagian.

Jika kamu memiliki akses ke terminal atau workspace proyek, buat dan verifikasi file secara langsung.

Jika tidak, berikan kode lengkap beserta path file dan perintah untuk membuatnya.

Jangan mengklaim bahwa kode sudah diuji jika belum benar-benar dijalankan.

Setelah Phase 1 selesai, berhenti dan minta konfirmasi saya sebelum melanjutkan Phase 2.

**Final objective:**

Membangun ThreatLens sebagai portofolio Blue Team yang menunjukkan pemahaman nyata terhadap log analysis, detection engineering, risk scoring, MITRE ATT&CK, threat correlation, actor-centric investigation, dan incident reporting.

Saya ingin dapat menjelaskan bukan hanya bagaimana aplikasi bekerja, tetapi juga mengapa detection rule dibuat, bagaimana sebuah finding dihasilkan, bagaimana risk score dihitung, dan berdasarkan bukti apa beberapa IP dikorelasikan menjadi satu campaign.

Prioritaskan engineering correctness, explainability, reproducibility, dan kualitas investigasi daripada sekadar banyaknya fitur.
