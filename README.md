# worker-mail-checker

Domain intelligence REST API untuk email/DNS, RDAP, dan website tech stack — dibangun dengan [Hono](https://hono.dev) + TypeScript dan siap deploy ke Cloudflare Workers serta dijual lewat RapidAPI.

## Endpoints

Semua endpoint menggunakan `GET` dan menerima parameter `domain` yang fleksibel
(`https://www.example.com/about`, `user@example.com`, `example.com`, atau subdomain)
yang otomatis dinormalisasi ke root domain.

| Endpoint | Deskripsi |
| --- | --- |
| `GET /v1/domain/email-intel` | Provider email, SPF, DMARC, DKIM, MX, wildcard DNS, skor deliverability |
| `GET /v1/domain/rdap` | Informasi registrasi domain via RDAP (IANA bootstrap) yang dinormalisasi |
| `GET /v1/domain/tech-stack` | Deteksi CDN/WAF, hosting, CMS/framework, analytics + title/favicon/SSL |
| `GET /v1/domain/enrich` | Gabungan ketiga lookup di atas secara paralel (partial-success) |
| `GET /dock` | Website dokumentasi API (dirender dari file Markdown di `docs/`) |
| `GET /health` | Health check |
| `GET /` | Info API |

### Dokumentasi API

Dokumentasi setiap endpoint utama tersedia sebagai file Markdown berbahasa Inggris di folder `docs/`
(`index.md`, `email-intel.md`, `rdap.md`, `tech-stack.md`, `enrich.md`) dan ditampilkan
sebagai website bertema gelap dengan satu halaman per endpoint:

- `GET /dock` — Overview
- `GET /dock/email-intel` — Email & DNS Intelligence
- `GET /dock/rdap` — RDAP Domain Lookup
- `GET /dock/tech-stack` — Website Tech Stack
- `GET /dock/enrich` — Domain Enrichment

Sumber Markdown mentah dapat diakses di `GET /dock/<nama>.md`, misalnya `GET /dock/email-intel.md`.
`GET /docs` redirect ke `/dock`. Endpoint dokumentasi berada di luar `/v1/*` sehingga tidak
memerlukan header RapidAPI proxy secret.

### 1. Email & DNS Intelligence

```bash
curl "http://localhost:8787/v1/domain/email-intel?domain=example.com"
# opsional: &dkim_selector=google,custom-selector (1-5 selector, dipisah koma)
```

Fitur:

- Deteksi provider dari MX, SPF include chain rekursif, TXT verification, dan DKIM selector/CNAME:
  Google Workspace, Microsoft 365, Resend, Postmark, SendGrid, Mailgun, Zoho, Proton,
  Amazon SES, Mandrill, Brevo, Fastmail, Yahoo, Apple iCloud, Cloudflare Email Routing.
- SPF: parsing policy (`-all` / `~all` / `?all` / `+all`), redirect, include chain, hitungan lookup (limit 10).
- DMARC: policy (`reject` / `quarantine` / `none`), subdomain policy, `pct`, `rua`, `ruf`.
- DKIM: pengecekan selector umum + selector custom.
- Flag: `is_free_provider`, `is_disposable`, `has_valid_mx`, `is_deliverable_ready`, `wildcard_dns`, `deliverability_score`.
- Field tambahan:
  - `email_forwarder` (boolean): `true` bila MX mengarah ke layanan email forwarding/alias relay
    (Cloudflare Email Routing, ImprovMX, ForwardEmail, SimpleLogin/Addy, Firefox Relay, DuckDuckGo, dll).
  - `risk` (number 0–100): skor risiko dari sinyal disposable (+50), free provider (+10), tanpa null/invalid MX (+30),
    email forwarder (+5), wildcard DNS (+10), SPF tidak ada/invalid (+15) atau `+all` (+20) / `?all` (+5),
    DMARC tidak ada/invalid (+15) atau `none` (+10), dan DKIM tidak terdeteksi (+5).
  - `mx_host`: host MX prioritas terendah (mis. `gmail-smtp-in.l.google.com`), `null` bila tidak ada MX.
  - `mx_ip`: IP hasil resolve A (fallback AAAA) dari `mx_host`, `null` bila gagal/tidak ada.
  - `mx_info`: deskripsi MX terpilih, mis. `Using MX pointer gmail-smtp-in.l.google.com from DNS with priority: 5`.
  - `last_changed_at`: timestamp event RDAP `last changed` (ISO 8601, `null` bila TLD tanpa RDAP / gagal).
- **Wildcard DNS & CNAME/SPF chain handling**:
  - Probe nama acak (`<random>._domainkey.<domain>` dan `<random>.<domain>`) untuk mendeteksi wildcard DNS.
  - Selector DKIM hanya dihitung valid jika berisi public key asli (`p=...`), bukan hasil wildcard,
    dan key yang sama tidak muncul di beberapa selector (indikasi wildcard).
  - SPF include ditelusuri rekursif (dengan batas & deteksi loop); Resend dideteksi dari DKIM key
    sehingga record `amazonses.com` milik Resend tidak salah dilaporkan sebagai Amazon SES.
  - MX/TXT/DKIM mengikuti rantai CNAME melalui resolver DoH.

`is_deliverable_ready` bernilai `true` jika: punya MX valid, SPF valid dengan policy `-all`/`~all`,
serta DMARC valid dengan policy `reject`/`quarantine`. DKIM menambah 20 poin skor bila terdeteksi.

### 2. RDAP Domain Intelligence

```bash
curl "http://localhost:8787/v1/domain/rdap?domain=example.id"
```

Menggunakan IANA RDAP bootstrap (`https://data.iana.org/rdap/dns.json`, di-cache 24 jam di memori)
lalu menormalkan format lintas registry menjadi field seragam:

`registrar`, `created_at`, `updated_at`, `expires_at`, `domain_age_days`, `days_until_expiry`,
`nameservers`, `dnssec_enabled`, `status_flags`, `is_newly_registered`, `is_expiring_soon`, `is_expired`.

- `is_newly_registered`: umur domain < 30 hari.
- `is_expiring_soon`: sisa masa berlaku 0–30 hari.
- TLD yang tidak punya layanan RDAP di bootstrap (mis. `.io`) mengembalikan `422 RDAP_UNSUPPORTED_TLD`.
- Domain tidak terdaftar mengembalikan `404 DOMAIN_NOT_FOUND`.

### 3. Website Tech Stack

```bash
curl "http://localhost:8787/v1/domain/tech-stack?domain=vercel.com"
```

- HTTP GET ringan (tanpa headless browser), budget total ±4,2 detik, body HTML dibaca maksimal 300 KB.
- Mendeteksi:
  - CDN/WAF: Cloudflare, CloudFront, Fastly, Akamai
  - Hosting/Platform: Vercel, Netlify, Shopify, AWS, Render
  - CMS/Framework: WordPress, Webflow, Next.js, Astro, Ghost
  - Analytics/Marketing: GA4, Plausible, PostHog, Meta Pixel, Intercom, Stripe
- Sumber deteksi: response headers, cookie names, CNAME chain, HTML `<script>` / `<meta>` / pola HTML.
- Bonus: `http_status`, `final_url`, `redirect_chain`, `title`, `favicon`, `meta_generator`,
  `ssl` (`https_reachable`, HSTS, dan metadata sertifikat SSL best-effort dari CertSpotter CT logs).

### 4. Combined Enrichment

```bash
curl "http://localhost:8787/v1/domain/enrich?domain=example.com"
```

Menjalankan ketiga lookup secara paralel (`Promise.allSettled`):

- Jika sebagian gagal, response tetap `200` dengan data yang berhasil dan objek `partial_errors`:

```json
{
  "success": true,
  "data": {
    "email_intel": { "...": "..." },
    "rdap": { "...": "..." },
    "tech_stack": null,
    "partial_errors": {
      "tech_stack": { "status": 422, "code": "UNRESOLVABLE_DOMAIN", "message": "..." }
    }
  }
}
```

- Jika semua lookup gagal, response `502`/`504` dengan `error.code = "ALL_LOOKUPS_FAILED"` (tidak ada silent failure).

## Normalisasi Input & Proteksi SSRF

- Input diterima dalam bentuk URL (http/https), email, domain, atau subdomain; diambil hostname-nya,
  lalu diambil root/registrable domain (mendukung suffix seperti `co.id`, `co.uk`, `github.io`, `vercel.app`, dll).
- IP literal dan hostname lokal (`localhost`, `*.local`, `*.internal`, `metadata.google.internal`, dll)
  ditolak dengan `422 SSRF_BLOCKED`.
- Untuk tech-stack, setiap hostname di-resolve via DoH; IP hasil resolve dicek terhadap range privat/reserved
  (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10`,
  `::1`, `fc00::/7`, `fe80::/10`, multicast, dll). Redirect diikuti manual (maks 5 hop) dan setiap hop
  divalidasi ulang (hanya http/https, port 80/443, host & IP dicek ulang).

## Validasi Ketat, Error Format, & RapidAPI

Semua response memakai envelope konsisten:

```json
{ "success": true, "data": { } }
{ "success": false, "error": { "code": "INVALID_QUERY", "message": "...", "details": [] } }
```

- Query divalidasi dengan Zod `strictObject`; parameter tidak dikenal, duplikat, atau kosong → `400`.
- Status code: `400` input/query tidak valid, `404` data tidak ditemukan (mis. RDAP), `422` target diblokir SSRF /
  TLD RDAP tidak didukung / domain tidak punya A/AAAA, `504` timeout upstream, `502` kegagalan upstream.
- **RapidAPI Proxy Isolation**: middleware memeriksa header `x-rapidapi-proxy-secret` untuk semua route `/v1/*`.
  - Mode production (`ENVIRONMENT=production`, default di `wrangler.jsonc`): header wajib cocok dengan secret
    `RAPIDAPI_PROXY_SECRET`; jika tidak → `401 UNAUTHORIZED`; jika secret belum diset → `500 SERVER_MISCONFIGURED`.
  - Mode development (`ENVIRONMENT=development`, otomatis dipakai oleh `npm run dev`): validasi di-skip.

## Menjalankan lokal

```bash
npm install
npm run dev          # http://localhost:8787 (ENVIRONMENT=development, tanpa cek proxy secret)
```

Opsional: salin `.dev.vars.example` menjadi `.dev.vars` untuk secret lokal.

Script lain:

| Perintah | Fungsi |
| --- | --- |
| `npm run typecheck` | `tsc --noEmit` |
| `npm run cf-typegen` | Regenerate tipe binding dari `wrangler.jsonc` |
| `npm run deploy` | Deploy ke Cloudflare Workers |

## Deploy ke Cloudflare Workers

```bash
npx wrangler login
npx wrangler secret put RAPIDAPI_PROXY_SECRET   # nilai dari dashboard RapidAPI (Proxy Secret)
npm run deploy
```

Lalu daftarkan URL worker (`https://worker-mail-checker.<subdomain>.workers.dev`) di RapidAPI.
Jangan lupa set `ENVIRONMENT` tetap `production` di `wrangler.jsonc` (default).

## Struktur proyek

```
src/
├── index.ts                  # Hono app, middleware, error/notFound handler
├── types.ts                  # Tipe Bindings (Env)
├── middleware/
│   └── rapidapi.ts           # Validasi x-rapidapi-proxy-secret (production only)
├── routes/
│   ├── v1.ts                 # Route /v1/domain/*
│   └── docs.ts               # Website dokumentasi /dock (render Markdown)
├── md.d.ts                   # Deklarasi modul impor *.md
└── lib/
    ├── errors.ts             # AppError & serialisasi error
    ├── validation.ts         # Zod schemas, normalisasi domain, cek IP SSRF
    ├── domain-utils.ts       # Helper hostname/suffix
    ├── dns.ts                # Klien DNS-over-HTTPS + cache
    ├── providers-data.ts     # Aturan provider, free/disposable list, selector DKIM
    ├── email-intel.ts        # Logic email & DNS intelligence
    ├── rdap.ts               # Logic RDAP + normalisasi
    └── tech-stack.ts         # Fetch aman + deteksi teknologi + info SSL
docs/
├── index.md                  # Overview, auth, format error
├── email-intel.md
├── rdap.md
├── tech-stack.md
└── enrich.md
```
