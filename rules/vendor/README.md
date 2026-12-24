# Vendor rule manifests

> **NOT PRODUCTION-READY — LAB/STAGING ONLY.** Jangan import atau enforce worksheet ini pada aplikasi, WAF, atau firewall produksi. Sintaks dan perilaku belum diuji pada appliance live maupun traffic aplikasi Anda. Label action di CSV hanya kandidat untuk validasi lab, bukan instruksi deployment.
>
> **Network IOCs are enrichment/hunting only.** Jangan jadikan IP/domain dari paket ini permanent block. Pengecualian incident response harus diverifikasi dengan telemetry terkini, disetujui secara eksplisit, dibatasi scope-nya, diberi expiry, dan ditinjau untuk dihapus.

Paket ini menerjemahkan indikator ARTEX dan perilaku scanner agentic ke worksheet konfigurasi manual untuk tiga platform. Kandidat `block/enforce/drop` hanya untuk pengujian terisolasi pada lab/staging. UA, header, marker SQL hasil laporan, source-map, XSS/NoSQL/LDAP/GraphQL context, dan command-canary tetap **alert/context**. Response secret detection dibatasi pada platform yang dapat memeriksa response.

| Platform | Entry | Lab-only candidate action |
|---|---:|---|
| F5 BIG-IP Advanced WAF / ASM 17.1.x | 65 | Enforce only for mapped high-confidence IDs |
| FortiWeb 7.4.x (baseline 7.4.10) | 71 | Alert & Deny for mapped high-confidence IDs |
| Palo Alto PAN-OS 11.1.x (11.1.3+) | 72 | Drop for mapped high-confidence IDs |

Kolom `target_version` pada setiap CSV menandai baseline sintaks yang dipakai; ini bukan bukti kompatibilitas atau kesiapan produksi. CSV bukan file import siap pakai. Validasi versi build, lisensi, field mapping, dan false positive secara manual di lab/staging.

## F5 BIG-IP Advanced WAF / ASM

`f5_bigip_awaf_signatures.csv` berisi rule DSL untuk kolom **Rule** pada custom attack signature. Untuk lab/staging saja, kandidat enforcement dapat diuji pada enam ID yang disebutkan; jangan pasang di policy produksi. `AOF-WAF-020` memakai signature type Response dan perlu validasi lab. CSV ini adalah lembar input manual, bukan file import XML. Rule `AOF-WAF-015` perlu decoder JWT di aplikasi/API gateway dan tidak dibuat sebagai regex raw request.

## FortiWeb

`fortiweb_custom_signatures.csv` adalah worksheet manual untuk **Web Protection > Known Attacks > Custom Signature**, baseline branch 7.4.x. Action `Alert & Deny` pada enam ID hanya kandidat uji lab/staging; jangan kaitkan worksheet ini ke protection profile produksi. Untuk response private-key marker, validasi mode dan response rewrite di lab. Setiap baris memakai satu condition. Kaitkan signature ke group sesuai kolom `group` hanya dalam environment uji.

## Palo Alto Networks NGFW / PAN-OS

`paloalto_pan_os_signatures.csv` berisi worksheet field untuk custom vulnerability threat signature, baseline PAN-OS 11.1.x. `Drop` pada enam ID hanya kandidat uji lab/staging. Jangan aktifkan threat ID ini pada Vulnerability Protection profile produksi. Contoh ID `6800001+` dan batas fitur tetap perlu diverifikasi pada appliance target.

PAN-OS Threat Prevention bukan reverse-proxy WAF. Gunakan ini untuk threat inspection pada traffic yang dapat didecode oleh firewall. Untuk korelasi urutan route enumeration lalu exploit attempts (`AOF-BEH-011`), kirim log vendor ke SIEM dan korelasikan pada trusted client IP + host dalam jendela lima menit.

## Batas inspeksi response dan tindakan

- Response private-key marker dapat dipetakan ke signature type `Response` di F5. Di FortiWeb, gunakan custom Data Leakage dan validasi mode; FAQ Fortinet memperingatkan erase dapat hanya mem-mask isi dan menyarankan response rewrite untuk pencegahan yang andal.
- Worksheet PAN-OS tidak memasang private-key body matcher untuk response 2xx. PAN-OS di paket ini dipakai sebagai NGFW Threat Prevention; gunakan reverse-proxy DLP atau app control untuk menahan response tersebut.
- `AOF-WAF-018` (`isCliRequest`) hanya konteks pada route One API yang relevan. Jangan block header itu secara global.
- `AOF-WAF-019` adalah marker laporan agent yang belum diverifikasi sebagai payload berhasil; tetap alert-only.

## Aturan dan false positive

- User-Agent dan tool name adalah sinyal pendukung, bukan dasar block tunggal.
- Placeholder path, OAST marker, dan file discovery dapat muncul saat pentest sah; mulai dengan alert.
- Signature matching per-request tidak melihat seluruh urutan adaptif scanner. Pakai `rules/behavioral_rules.yaml` untuk korelasi temporal.
- WAF/firewall tidak melihat koneksi OAST keluar dari server kecuali ada DNS/proxy/egress telemetry.

## Dokumentasi vendor

- F5: [Writing Custom Attack Signatures](https://techdocs.f5.com/en-us/bigip-14-1-0/big-ip-asm-attack-and-bot-signatures-14-1-0/writing-custom-attack-signatures.html) dan [Signature Syntax](https://techdocs.f5.com/en-us/bigip-14-1-0/big-ip-asm-attack-and-bot-signatures-14-1-0/signature-syntax.html)
- Fortinet: [Defining custom data leak & attack signatures](https://docs.fortinet.com/document/fortiweb/7.4.2/administration-guide/780071/defining-custom-data-leak-attack-signatures)
- Palo Alto Networks: [Create a Custom Threat Signature](https://docs.paloaltonetworks.com/advanced-threat-prevention/custom-signatures/custom-application-and-threat-signatures/create-a-custom-threat-signature), [Custom Signature Contexts](https://docs.paloaltonetworks.com/advanced-threat-prevention/custom-signatures-reference/custom-signature-contexts), dan [Pattern Requirements](https://docs.paloaltonetworks.com/advanced-threat-prevention/custom-signatures/custom-application-and-threat-signatures/custom-signature-pattern-requirements)




