# Vendor rule manifests

Paket ini menerjemahkan indikator ARTEX dan perilaku scanner agentic ke lembar konfigurasi untuk tiga platform. `AOF-WAF-006`, `AOF-WAF-011`, `AOF-WAF-012`, `AOF-WAF-022`, `AOF-WAF-023`, dan route-scoped `AOF-WAF-024` ditandai **block/enforce/drop** karena polanya cukup tegas bila dipasang pada route yang sesuai. UA, header, marker SQL hasil laporan, source-map, XSS/NoSQL/LDAP/GraphQL context, dan command-canary tetap **alert/staging**. Response secret detection dibatasi pada platform yang dapat memeriksa response.

| Platform | Entry | Pilot action |
|---|---:|---|
| F5 BIG-IP Advanced WAF / ASM 17.1.x | 65 | Enforce only for mapped high-confidence IDs |
| FortiWeb 7.4.x (baseline 7.4.10) | 71 | Alert & Deny for mapped high-confidence IDs |
| Palo Alto PAN-OS 11.1.x (11.1.3+) | 72 | Drop for mapped high-confidence IDs |

Kolom `target_version` pada setiap CSV menandai baseline sintaks yang dipakai. Ini baseline kompatibilitas konten; pastikan versi build dan license appliance cocok sebelum memasukkan rule.

## F5 BIG-IP Advanced WAF / ASM

`f5_bigip_awaf_signatures.csv` berisi rule DSL untuk kolom **Rule** pada custom attack signature. Baseline BIG-IP 17.1.x tercakup dalam dokumentasi signature DSL. Buat signature bertipe Request, masukkan DSL, lalu masukkan signature ke signature set yang dipakai oleh policy aplikasi. Gunakan **Enforced block + alarm** untuk `AOF-WAF-006`, `AOF-WAF-011`, `AOF-WAF-012`, `AOF-WAF-022`, `AOF-WAF-023`, dan route-scoped `AOF-WAF-024`; pertahankan staging pada indikator kontekstual. `AOF-WAF-020` memakai signature type Response dan perlu divalidasi pada BIG-IP 17.1.x. CSV ini adalah lembar input, bukan file import XML. Rule `AOF-WAF-015` perlu decoder JWT di aplikasi/API gateway dan tidak dibuat sebagai regex raw request.

## FortiWeb

`fortiweb_custom_signatures.csv` adalah lembar input untuk **Web Protection > Known Attacks > Custom Signature**, dengan baseline branch 7.4.x. Untuk indikator kontekstual, set `Direction=Request`, `Action=Alert`, `Case Sensitive=No`, lalu pilih `Target` dan masukkan `Regex`. Untuk `AOF-WAF-006`, `011`, `012`, `022`, `023`, dan route-scoped `024`, worksheet memakai `Alert & Deny` pada route yang memang sesuai. Response private-key marker memakai Direction=Response; `Erase & Alert` perlu mode aktif, dan dokumentasi Fortinet menyarankan response rewrite untuk pencegahan yang andal. Setiap baris memakai satu condition. Kaitkan signature ke group sesuai kolom `group`: `AOF-Indicator-Alert` untuk indikator dan payload, `AOF-ToolContext-Alert` untuk tool/User-Agent ber-confidence rendah. Custom signatures dalam satu group dievaluasi sebagai OR, sedangkan conditions dalam satu signature sebagai AND. Kaitkan group ke signature rule/protection profile aplikasi.

## Palo Alto Networks NGFW / PAN-OS

`paloalto_pan_os_signatures.csv` berisi field untuk custom vulnerability threat signature, diset ke baseline PAN-OS 11.1.x. Buat custom threat bertipe vulnerability, tambahkan satu Pattern Match condition dengan context dan pattern pada CSV, enable threat ID di Vulnerability Protection profile, lalu gunakan `Drop` untuk `AOF-WAF-006`, `011`, `012`, `022`, `023`, dan route-scoped `024`; gunakan `Alert` untuk indikator kontekstual lain. Contoh ID `6800001+` berlaku pada PAN-OS 10.0+; pastikan ID belum digunakan. PAN-OS yang lebih lama memakai rentang ID berbeda dan batas regex lebih ketat. Fitur ini memerlukan Threat Prevention atau Advanced Threat Prevention. Inspection HTTP terenkripsi memerlukan decryption policy yang sesuai.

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




