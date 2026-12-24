# artex_ioc_kit

**Versi:** 1.3.0  
**Tanggal kurasi:** 24 Desember 2026  
**Tujuan:** starter kit threat hunting dan tuning WAF untuk ARTEX serta agentic offensive frameworks (AOF) / AI-assisted scanners yang sejenis.

## Cakupan

Kit ini menggabungkan indikator dan TTP publik tentang ARTEX dan beberapa framework terkait: CAIRN, PentAGI, CyberStrikeAI, HexStrike AI, serta fork/varian seperti ScopeWeaver. Kit juga mencakup perilaku umum automated/agentic scanning yang bisa muncul tanpa User-Agent atau nama framework yang jelas.

**Pemisahan penting:**
- `ARTEX-specific`: indikator dengan sumber langsung yang mengaitkannya ke ARTEX.
- `Cross-framework`: fingerprint framework AOF lain yang disebut oleh sumber.
- `Generic scanner/tool`: `curl`, `wget`, Python HTTP clients, Nmap, Nuclei, ffuf, sqlmap, dan sejenisnya. Ini konteks saja karena juga digunakan secara sah.
- `Generic attack pattern`: SQLi, SSRF, XXE, SSTI, path traversal, file upload, dan sensitive-file discovery. Ini bukan signature eksklusif ARTEX.

## Isi paket

| Path | Isi |
|---|---|
| `data/ioc_master.csv` | IOC dan fingerprint dengan confidence, direction, sumber, dan caveat. |
| `data/historical_network_iocs.csv` | IP historis dari advisori FBI. Dipisah antara ARTEX/campaign-related dan daftar broad agentic/SI-enabled. Jangan auto-block. |
| `data/egress_watchlist.csv` | LLM API, webhook, dan OAST endpoints untuk monitoring egress; bukan denylist. |
| `data/framework_matrix.json` | Perbandingan framework, status observasi, relevansi WAF, dan sumber. |
| `data/sources.csv` | Daftar sumber dan tanggal publikasi. |
| `rules/waf_signatures.yaml` | Signature vendor-neutral: lokasi inspeksi, regex, confidence, severity, dan aksi yang disarankan. |
| `rules/behavioral_rules.yaml` | Behavioral detections untuk rate, path diversity, client-family burst, retry mutation, upload-followed-by-fetch, dan multi-IP probing. |
| `rules/modsecurity_logonly.conf` | Contoh awal ModSecurity dalam mode `pass,log`; bukan konfigurasi produksi final. |
| `rules/vendor/` | Rule manifests untuk F5 BIG-IP Advanced WAF, FortiWeb, dan Palo Alto PAN-OS; mulai dari alert/staging. |
| `tests/waf_test_vectors.csv` | Marker test non-destruktif untuk menguji positive/negative matching. |
| `docs/telemetry_coverage.csv` | Pemisahan deteksi WAF vs SIEM/EDR/DB/DNS/egress. |

## Cara menggunakan

1. Mulai dengan `data/ioc_master.csv` dan `rules/waf_signatures.yaml` untuk membuat custom rule dalam mode log/alert.
2. Pastikan WAF memeriksa URI, query, header, request body, dan multipart filename. Aktifkan body inspection dengan batas ukuran yang sesuai.
3. Normalisasi URL dan decoding secara konsisten sebelum matching. Uji percent/double encoding, variasi case, content-type, multipart, JSON, XML, dan parameter duplikat.
4. Terapkan behavioral rules menggunakan log WAF/CDN/reverse proxy dan SIEM. Gunakan **real client IP** hanya dari trusted proxy chain.
5. Gunakan `tests/waf_test_vectors.csv` untuk regression test sebelum dan sesudah deployment.
6. Jalankan minimal satu siklus observasi (misalnya 7-14 hari) dengan baseline aplikasi, lalu tuning false positive. Baru pertimbangkan challenge/block untuk signature ber-confidence tinggi.
7. Sinkronkan feed eksternal secara berkala dan catat `first_seen`, `last_seen`, `source`, `confidence`, `expires_at`, serta alasan perubahan.

## Threshold awal (bukan angka universal)

- Microsoft: sumber yang meminta **100+ distinct paths** dan **50+ client 4xx** dalam satu menit dari satu IP patut diinvestigasi; ARTEX UAs `artex-enrich` dan `norma` juga ditandai.
- MyCERT merangkum sinyal **3+ User-Agent families dari satu IP per menit**, dengan scanner fingerprint dan burst; jadikan alert/composite, bukan pemblokiran otomatis.
- Behavioral rules lain dalam YAML adalah starter heuristics. Baseline sesuai aplikasi, shared NAT, CDN, uptime monitors, crawler, CI/CD dan approved pentest.

## IP indicators: jangan langsung blokir permanen

`historical_network_iocs.csv` menempatkan IP sebagai **historical enrichment**. FBI memperingatkan bahwa IP cloud/virtualisasi dapat dinamis atau dipakai ulang. Beberapa daftar FBI meliputi aktivitas agentic/SI-enabled yang lebih luas, bukan ARTEX saja. Gunakan untuk pencarian historis atau enrichment; validasi reputasi saat ini, ASN, hosting, waktu observasi, dan telemetry internal sebelum tindakan.

## Batasan deteksi

- User-Agent, header, marker, IP, dan nama file mudah diganti atau dipalsukan. User-Agent dari AI page-reader/coding tools (mis. Claude Code, Qwen Code, Kimi CLI) hanya konteks; tandai hanya bila berkorelasi dengan scan/exploit burst.
- Bila nama scanner/framework tidak diketahui, gunakan korelasi perilaku `AOF-BEH-011` untuk urutan enumerasi route lalu percobaan beberapa keluarga serangan. Hasilnya menunjukkan perilaku otomatis/agentic-like, bukan bukti bahwa AI digunakan.
- WAF tidak dapat membuktikan bahwa upload menghasilkan file di filesystem; korelasikan dengan EDR/FIM.
- WAF tidak dapat melihat koneksi callback OAST yang keluar dari server; gunakan DNS, proxy, egress firewall, atau NDR.
- IDOR dan business-logic authorization tidak bisa diselesaikan dengan regex; validasi authorization di aplikasi/API gateway.
- Webserver spawning shell, DB log poisoning, cloud credential abuse, and role changes memerlukan EDR, database audit, identity/cloud audit, dan SIEM.
- Regex dalam paket adalah starter signatures, bukan pengganti OWASP CRS atau native WAF managed rules.

## Upstream detection content

Repositori **ThreatDefence/agentic-attack-detections** (MIT license) menyediakan rules lintas framework dan beberapa format, termasuk WAF untuk Cloudflare, AWS WAF, dan Azure WAF. Periksa rilis terbaru, baca provenance indikator, jalankan test suite, dan ambil hanya rule yang cocok dengan arsitektur Anda: https://github.com/ThreatDefence/agentic-attack-detections

Proofpoint/Emerging Threats juga merilis 12 Suricata rules ARTEX (DNS/TLS, HTTP response headers/cookie, dan User-Agent). Rule Suricata perlu diadaptasi/diterapkan pada IDS/NDR, bukan diimpor mentah sebagai WAF rule:
- https://www.proofpoint.com/us/blog/threat-insight/security-brief-emerging-threats-artex-signatures-available-community
- https://community.emergingthreats.net/t/coverage-for-artex-and-agentic-offensive-frameworks-aofs/3623

Gunakan OWASP CRS sebagai fondasi generik untuk SQLi, XSS, LFI/RFI, code injection, SSTI, shell injection, scanner/bot detection, dan kategori terkait: https://coreruleset.org/

## Sumber riset primer dan advisori

Lihat `data/sources.csv`. Sumber kunci termasuk Microsoft Threat Intelligence (25 Nov 2026), FBI/IC3 (13 Nov dan 5 Des 2026), CISA (1 Des 2026), MyCERT (10 Des 2026), Google GTIG (30 Okt dan 16 Nov 2026), serta Proofpoint (21 Des 2026).

## Versi dan provenance

- Kit dibuat sebagai curated starter content pada 2026-12-24.
- Setiap indikator memuat `source_id` di CSV. Baca sumber sebelum mengubah confidence atau action.
- `Medium` atau `Low` tidak berarti malicious secara pasti; confidence di sini adalah klasifikasi operasional untuk prioritas triage, bukan skor resmi vendor.
- Jangan menghilangkan source ID ketika menyalin rule ke WAF/SIEM.
# artex_agentic_attack_indicator_detection
