# Mail Checker & DNS Intelligence API

A domain intelligence API for email configuration, domain registration data, and website technology detection. Use it to validate leads, check email deliverability, screen domains for risk, enrich CRM records, or research a website's infrastructure.

The API exposes four endpoints:

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/v1/domain/email-intel` | Mail provider detection, SPF/DMARC/DKIM, MX, wildcard DNS, deliverability and risk scores |
| `GET` | `/v1/domain/rdap` | Domain registration data via RDAP: registrar, age, expiry, nameservers, DNSSEC |
| `GET` | `/v1/domain/tech-stack` | CDN/WAF, hosting, CMS/framework, analytics, HSTS, and SSL certificate detection |
| `GET` | `/v1/domain/enrich` | Combined email-intel, RDAP, and tech-stack lookups in one request (partial-success) |

## Base URL

```
https://<your-api-host>.p.rapidapi.com
```

Replace `<your-api-host>` with the host shown in your RapidAPI dashboard.

## Authentication

RapidAPI handles authentication. Include these headers in every request:

| Header | Value |
| --- | --- |
| `X-RapidAPI-Key` | Your RapidAPI application key |
| `X-RapidAPI-Host` | The API host from your RapidAPI dashboard |

## Quick Start

```bash
curl --request GET \
  --url "https://<your-api-host>.p.rapidapi.com/v1/domain/email-intel?domain=example.com" \
  --header "X-RapidAPI-Key: YOUR_API_KEY" \
  --header "X-RapidAPI-Host: <your-api-host>.p.rapidapi.com"
```

## Input Format

Every endpoint requires the `domain` query parameter. The value can be:

| Input | Normalized to |
| --- | --- |
| `example.com` | `example.com` |
| `https://www.example.com/about` | `example.com` |
| `user@example.co.id` | `example.co.id` |
| `api.sub.example.com` | `example.com` |

The API extracts the hostname and reduces it to the registrable root domain, including second-level suffixes such as `co.id` and platform domains such as `github.io` and `vercel.app`.

Private and local targets are rejected with `422 SSRF_BLOCKED`. This includes IP literals, `localhost`, private IP ranges, link-local addresses, and cloud metadata hostnames.

## Response Format

All endpoints return the same JSON envelope.

**Success**

```json
{
  "success": true,
  "data": {}
}
```

**Error**

```json
{
  "success": false,
  "error": {
    "code": "INVALID_QUERY",
    "message": "Invalid query parameters",
    "details": []
  }
}
```

`details` is optional and provides context such as invalid fields or blocked hosts. Boolean fields are always JSON booleans. Unavailable values are returned as `null`. Timestamps use ISO 8601 UTC format.

---

## 1. Email & DNS Intelligence

`GET /v1/domain/email-intel`

Analyzes a domain's email setup from public DNS records. Detects the mail provider from MX hosts, recursive SPF include chains, TXT verification records, and DKIM selectors. Parses SPF and DMARC, validates DKIM records, filters wildcard DNS responses, and returns deliverability and risk scores.

### Parameters

| Name | Required | Type | Description |
| --- | --- | --- | --- |
| `domain` | Yes | string | Domain, subdomain, URL, or email address |
| `dkim_selector` | No | string | Up to five additional DKIM selectors, comma-separated. Example: `google,resend` |

### Example Request

```bash
curl --request GET \
  --url "https://<your-api-host>.p.rapidapi.com/v1/domain/email-intel?domain=resend.com&dkim_selector=resend,google" \
  --header "X-RapidAPI-Key: YOUR_API_KEY" \
  --header "X-RapidAPI-Host: <your-api-host>.p.rapidapi.com"
```

### Key Response Fields

| Field | Type | Description |
| --- | --- | --- |
| `provider.primary` | string \| null | Detected mail provider |
| `provider.detected[]` | array | All matching providers with confidence, score, and evidence |
| `mx_host` | string \| null | MX host with the lowest priority |
| `mx_ip` | string \| null | Resolved IP of `mx_host` |
| `mx_info` | string \| null | MX description with priority |
| `email_forwarder` | boolean | MX points to an email forwarding or alias service |
| `has_valid_mx` | boolean | At least one valid MX record exists |
| `is_free_provider` | boolean | Domain belongs to a free email provider |
| `is_disposable` | boolean | Domain belongs to a disposable email service |
| `is_deliverable_ready` | boolean | MX, SPF, and DMARC meet the readiness criteria |
| `deliverability_score` | integer | Deliverability score from 0 to 100 |
| `deliverability_issues` | string[] | Issues that reduce deliverability |
| `risk` | integer | Risk score from 0 to 100; higher means riskier |
| `wildcard_dns` | boolean | Wildcard DNS behavior was detected |
| `spf` | object | SPF policy, includes, include chain, lookup count, and issues |
| `dmarc` | object | DMARC policy, subdomain policy, percentage, reporting addresses, and issues |
| `dkim` | object | Checked selectors, valid selectors, and wildcard-filtered selectors |
| `last_changed_at` | string \| null | RDAP `last changed` timestamp |

### Example Response

Shortened for readability. The actual response includes full provider evidence, MX records, the SPF include chain, DMARC tags, and DKIM selector details.

```json
{
  "success": true,
  "data": {
    "input": "resend.com",
    "domain": "resend.com",
    "wildcard_dns": false,
    "is_free_provider": false,
    "is_disposable": false,
    "email_forwarder": false,
    "risk": 0,
    "has_valid_mx": true,
    "is_deliverable_ready": true,
    "deliverability_score": 95,
    "deliverability_issues": [],
    "mx_host": "aspmx.l.google.com",
    "mx_ip": "142.250.4.27",
    "mx_info": "Using MX pointer aspmx.l.google.com from DNS with priority: 1",
    "last_changed_at": "2026-07-19T22:49:55.000Z",
    "provider": {
      "primary": "Google Workspace",
      "confidence": "high",
      "detected": [
        {
          "name": "Google Workspace",
          "confidence": "high",
          "score": 105,
          "evidence": [
            "mx: aspmx.l.google.com",
            "spf include: _spf.google.com",
            "dkim selector: google"
          ]
        }
      ]
    },
    "mx": {
      "records": [
        { "priority": 1, "host": "aspmx.l.google.com" }
      ],
      "null_mx": false
    },
    "spf": {
      "present": true,
      "raw": "v=spf1 include:_spf.google.com ~all",
      "valid": true,
      "policy": "~all",
      "includes": ["_spf.google.com"],
      "lookup_count": 1,
      "issues": []
    },
    "dmarc": {
      "present": true,
      "raw": "v=DMARC1; p=reject;",
      "valid": true,
      "policy": "reject",
      "subdomain_policy": null,
      "pct": null,
      "issues": []
    },
    "dkim": {
      "found": true,
      "selectors_checked": ["google", "selector1", "resend", "pm"],
      "selectors_found": [
        {
          "selector": "resend",
          "key_present": true,
          "cname_targets": []
        }
      ],
      "wildcard_filtered_selectors": []
    },
    "txt_records": [
      "v=spf1 include:_spf.google.com ~all"
    ]
  }
}
```

### Scoring

- **Deliverability score**: valid MX (+30); SPF `-all` (+25), `~all` (+20), `?all` (+10), or no `all` (+5); DMARC `reject` (+25), `quarantine` (+20), or `none` (+10); DKIM detected (+20).
- **Risk score**: disposable (+50); free provider (+10); missing, invalid, or null MX (+30); email forwarder (+5); wildcard DNS (+10); missing or invalid SPF (+15), `+all` (+20), or `?all` (+5); missing or invalid DMARC (+15) or `none` (+10); no detectable DKIM (+5).
- **Deliverability ready**: valid MX, enforced SPF (`-all` or `~all`), and enforced DMARC (`reject` or `quarantine`). A missing detectable DKIM record does not block readiness because selector names are often randomized.

---

## 2. RDAP Domain Lookup

`GET /v1/domain/rdap`

Retrieves domain registration data from the authoritative registry through RDAP, not WHOIS. The API resolves the correct RDAP server from the IANA bootstrap file and normalizes registry responses into the same fields across TLDs.

### Parameters

| Name | Required | Type | Description |
| --- | --- | --- | --- |
| `domain` | Yes | string | Domain, subdomain, URL, or email address |

### Example Request

```bash
curl --request GET \
  --url "https://<your-api-host>.p.rapidapi.com/v1/domain/rdap?domain=example.id" \
  --header "X-RapidAPI-Key: YOUR_API_KEY" \
  --header "X-RapidAPI-Host: <your-api-host>.p.rapidapi.com"
```

### Response Fields

| Field | Type | Description |
| --- | --- | --- |
| `registrar` | string \| null | Registrar name |
| `created_at` | string \| null | Registration date |
| `updated_at` | string \| null | Last update date |
| `expires_at` | string \| null | Expiration date |
| `domain_age_days` | integer \| null | Domain age in days |
| `days_until_expiry` | integer \| null | Days remaining until expiry |
| `nameservers` | string[] | Nameservers for the domain |
| `dnssec_enabled` | boolean \| null | DNSSEC delegation status |
| `status_flags` | string[] | Normalized domain status values |
| `is_newly_registered` | boolean \| null | `true` when the domain is younger than 30 days |
| `is_expiring_soon` | boolean \| null | `true` when 0–30 days remain before expiry |
| `is_expired` | boolean \| null | `true` when the domain has passed its expiry date |
| `rdap_server` | string | RDAP server used for the lookup |
| `handle` | string \| null | Registry handle for the domain |

### Example Response

```json
{
  "success": true,
  "data": {
    "input": "example.id",
    "domain": "example.id",
    "tld": "id",
    "rdap_server": "https://rdap.pandi.id/rdap/",
    "handle": "21848392_DOMAIN_ID-ID",
    "registrar": "PT Jagoan Hosting Indonesia",
    "created_at": "2026-05-07T14:26:24.000Z",
    "updated_at": "2026-05-07T14:40:40.000Z",
    "expires_at": "2027-05-07T23:59:59.000Z",
    "domain_age_days": 223,
    "days_until_expiry": 142,
    "nameservers": [
      "mitch.ns.cloudflare.com",
      "nicole.ns.cloudflare.com"
    ],
    "dnssec_enabled": false,
    "status_flags": ["active"],
    "is_newly_registered": false,
    "is_expiring_soon": false,
    "is_expired": false
  }
}
```

### Notes

- TLDs without an RDAP service return `422 RDAP_UNSUPPORTED_TLD`.
- Domains without a registration record return `404 DOMAIN_NOT_FOUND`.
- The IANA bootstrap file is cached for 24 hours.

---

## 3. Website Tech Stack

`GET /v1/domain/tech-stack`

Fetches a website with a lightweight HTTP GET, without a headless browser, and detects technologies from response headers, cookie names, DNS CNAME chains, and HTML patterns.

### Parameters

| Name | Required | Type | Description |
| --- | --- | --- | --- |
| `domain` | Yes | string | Domain, subdomain, URL, or email address |

### Example Request

```bash
curl --request GET \
  --url "https://<your-api-host>.p.rapidapi.com/v1/domain/tech-stack?domain=vercel.com" \
  --header "X-RapidAPI-Key: YOUR_API_KEY" \
  --header "X-RapidAPI-Host: <your-api-host>.p.rapidapi.com"
```

### Detected Categories

| Category | Technologies |
| --- | --- |
| CDN / WAF | Cloudflare, CloudFront, Fastly, Akamai |
| Hosting | Vercel, Netlify, Shopify, AWS, Render |
| CMS / Framework | WordPress, Webflow, Next.js, Astro, Ghost |
| Analytics / Marketing | GA4, Plausible, PostHog, Meta Pixel, Intercom, Stripe |

### Response Fields

| Field | Type | Description |
| --- | --- | --- |
| `http_status` | integer | HTTP status of the final response |
| `final_url` | string | Final URL after redirects |
| `redirect_chain` | string[] | URLs visited during redirects |
| `title` | string \| null | Page title |
| `favicon` | string | Favicon URL or fallback `/favicon.ico` |
| `meta_generator` | string \| null | `<meta name="generator">` value |
| `cname_chain` | string[] | CNAME chain for the apex domain and `www` |
| `technologies` | object | Detected technologies grouped by category |
| `evidence` | object | Evidence for each detected technology |
| `ssl.https_reachable` | boolean | Whether the final response used HTTPS |
| `ssl.hsts` | boolean | Whether HSTS is enabled |
| `ssl.hsts_max_age` | integer \| null | HSTS max-age in seconds |
| `ssl.certificate` | object \| null | Certificate metadata from CertSpotter CT logs |

### Example Response

```json
{
  "success": true,
  "data": {
    "input": "vercel.com",
    "domain": "vercel.com",
    "http_status": 200,
    "final_url": "https://vercel.com/",
    "redirect_chain": ["https://vercel.com/"],
    "title": "Agentic Infrastructure - Vercel",
    "favicon": "https://assets.vercel.com/image/upload/q_auto/front/favicon/vercel/favicon.ico",
    "meta_generator": null,
    "content_type": "text/html; charset=utf-8",
    "html_truncated": true,
    "cname_chain": [],
    "ssl": {
      "https_reachable": true,
      "final_protocol": "https",
      "hsts": true,
      "hsts_max_age": 31536000,
      "hsts_include_subdomains": true,
      "hsts_preload": true,
      "certificate": {
        "issuer": "Let's Encrypt",
        "not_after": "2027-02-25T03:47:19.000Z",
        "days_until_expiry": 71,
        "revoked": false,
        "source": "certspotter_ct"
      }
    },
    "technologies": {
      "cdn_waf": [],
      "hosting_platform": ["Vercel"],
      "cms_framework": ["Next.js"],
      "analytics_marketing": []
    },
    "evidence": {
      "Vercel": ["header: x-vercel-id", "header: x-vercel-cache"],
      "Next.js": ["header: x-powered-by", "html: /_next/static/"]
    }
  }
}
```

### Notes

- The total fetch budget is about 4.2 seconds; the HTML body is limited to 300 KB.
- Redirects are followed manually up to five hops.
- Each hop must use HTTP/HTTPS on port 80 or 443 and is re-resolved to block private or reserved IPs.
- `ssl.certificate` is best-effort. If CertSpotter is unavailable or times out, it is `null` and the endpoint still succeeds.

---

## 4. Domain Enrichment

`GET /v1/domain/enrich`

Runs the email intelligence, RDAP, and tech stack lookups in parallel and returns the combined result in one request. If one or two lookups fail, the response is still HTTP 200 with the successful data and a `partial_errors` object. If all three fail, the API returns `502` or `504` with code `ALL_LOOKUPS_FAILED`.

### Parameters

| Name | Required | Type | Description |
| --- | --- | --- | --- |
| `domain` | Yes | string | Domain, subdomain, URL, or email address |

### Example Request

```bash
curl --request GET \
  --url "https://<your-api-host>.p.rapidapi.com/v1/domain/enrich?domain=example.com" \
  --header "X-RapidAPI-Key: YOUR_API_KEY" \
  --header "X-RapidAPI-Host: <your-api-host>.p.rapidapi.com"
```

### Response Fields

| Field | Type | Description |
| --- | --- | --- |
| `email_intel` | object \| null | Full email intelligence result |
| `rdap` | object \| null | Full RDAP result |
| `tech_stack` | object \| null | Full tech stack result |
| `partial_errors` | object | Failed lookups keyed by `email_intel`, `rdap`, or `tech_stack` |

### Example Response

Shortened. Each nested object contains the complete fields of its standalone endpoint.

```json
{
  "success": true,
  "data": {
    "input": "example.com",
    "domain": "example.com",
    "email_intel": {
      "domain": "example.com",
      "risk": 45,
      "has_valid_mx": false,
      "is_deliverable_ready": false,
      "deliverability_score": 50,
      "provider": {
        "primary": null,
        "confidence": null,
        "detected": []
      }
    },
    "rdap": {
      "domain": "example.com",
      "registrar": "RESERVED-Internet Assigned Numbers Authority",
      "domain_age_days": 11447,
      "days_until_expiry": 240,
      "is_expiring_soon": false
    },
    "tech_stack": {
      "domain": "example.com",
      "http_status": 200,
      "final_url": "https://example.com/",
      "technologies": {
        "cdn_waf": ["Cloudflare"],
        "hosting_platform": [],
        "cms_framework": [],
        "analytics_marketing": []
      }
    },
    "partial_errors": {}
  }
}
```

### Partial Success Example

```json
{
  "success": true,
  "data": {
    "input": "example.id",
    "domain": "example.id",
    "email_intel": { "domain": "example.id", "risk": 45 },
    "rdap": { "domain": "example.id", "registrar": "PT Jagoan Hosting Indonesia" },
    "tech_stack": null,
    "partial_errors": {
      "tech_stack": {
        "status": 422,
        "code": "UNRESOLVABLE_DOMAIN",
        "message": "Domain example.id has no A/AAAA records to fetch",
        "details": { "hostname": "example.id" }
      }
    }
  }
}
```

---

## Error Codes

| Status | Code | Meaning |
| --- | --- | --- |
| `400` | `INVALID_QUERY` | Missing, unknown, duplicate, or malformed query parameter |
| `400` | `INVALID_INPUT` | The domain value is not a valid domain, URL, or email address |
| `401` | `UNAUTHORIZED` | Missing or invalid proxy secret |
| `404` | `DOMAIN_NOT_FOUND` | No RDAP record found for the domain |
| `422` | `SSRF_BLOCKED` | Private, local, or blocked target |
| `422` | `RDAP_UNSUPPORTED_TLD` | TLD has no RDAP service |
| `422` | `UNRESOLVABLE_DOMAIN` | Domain has no A or AAAA records |
| `422` | `TOO_MANY_REDIRECTS` | Website exceeded the redirect limit |
| `502` | `DNS_UPSTREAM_ERROR` | DNS-over-HTTPS upstream failure |
| `502` | `RDAP_UPSTREAM_ERROR` | RDAP registry error |
| `502` | `TARGET_UNREACHABLE` | Website could not be fetched |
| `502` | `ALL_LOOKUPS_FAILED` | All enrichment lookups failed |
| `504` | `DNS_TIMEOUT` / `RDAP_TIMEOUT` / `TARGET_TIMEOUT` | Upstream lookup or fetch timed out |
| `500` | `INTERNAL_ERROR` | Unexpected server error |

## Best Practices

- Cache responses for stable domains. DNS records and registration data change infrequently.
- Treat `null` fields as unavailable data, not as errors.
- Use `/v1/domain/enrich` when you need all three datasets for one domain to reduce round trips.
- Inspect `partial_errors` when using the enrich endpoint. A `null` section means that specific lookup failed while the rest succeeded.
- Use `dkim_selector` only when you know the selector name. Common selectors are checked automatically.
