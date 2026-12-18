# Website Tech Stack Detection

`GET /v1/domain/tech-stack`

## Purpose

This endpoint detects the technologies used by a website through a lightweight HTTP GET request without a headless browser. Detection is based on response headers, cookie names, DNS CNAME chains, and HTML patterns such as script tags, meta tags, and data attributes.

The total fetch budget is approximately 4.2 seconds, and the HTML body is limited to 300 KB. Redirects are followed manually up to five hops. Every hop must use HTTP or HTTPS on port 80 or 443, and the hostname is resolved again to ensure it does not point to a private or reserved IP address.

## Detected Categories

| Category | Key | Technologies |
| --- | --- | --- |
| CDN and WAF | `cdn_waf` | Cloudflare, CloudFront, Fastly, Akamai |
| Hosting platform | `hosting_platform` | Vercel, Netlify, Shopify, AWS, Render |
| CMS and framework | `cms_framework` | WordPress, Webflow, Next.js, Astro, Ghost |
| Analytics and marketing | `analytics_marketing` | GA4, Plausible, PostHog, Meta Pixel, Intercom, Stripe |

Each detected technology includes supporting evidence in the `evidence` object, such as `header: cf-ray`, `cookie: __cf_bm`, `cname: ...`, or `html: /_next/static/`.

## Query Parameters

| Parameter | Required | Type | Description |
| --- | --- | --- | --- |
| `domain` | Yes | string | Domain, subdomain, URL, or email address. Normalized to the registrable root domain. |

## Example Requests

```bash
# Domain
curl "http://localhost:8787/v1/domain/tech-stack?domain=vercel.com"

# Full URL (normalized to example.com)
curl "http://localhost:8787/v1/domain/tech-stack?domain=https://www.example.com/about"

# Email address (normalized to wordpress.org)
curl "http://localhost:8787/v1/domain/tech-stack?domain=info@wordpress.org"
```

## Response Fields

All fields below are located inside the `data` object.

| Field | Type | Description |
| --- | --- | --- |
| `input` | string | Original value provided by the user |
| `domain` | string | Normalized root domain |
| `http_status` | integer | HTTP status code of the final response |
| `final_url` | string | Final URL after following redirects |
| `redirect_chain` | string[] | All URLs visited during the redirect sequence |
| `title` | string \| null | Contents of the `<title>` element, limited to 300 characters |
| `favicon` | string | URL from `<link rel="icon">` or the fallback `/favicon.ico` |
| `meta_generator` | string \| null | Contents of `<meta name="generator">` when present |
| `content_type` | string \| null | `content-type` header of the final response |
| `html_truncated` | boolean | `true` when the HTML body exceeded 300 KB and was truncated |
| `cname_chain` | string[] | CNAME chain for the apex domain and `www` |
| `ssl` | object | HTTPS reachability, HSTS settings, and certificate metadata |
| `technologies` | object | Detected technologies grouped by category |
| `evidence` | object | Map of technology name to the evidence that triggered detection |

### SSL Object

| Field | Type | Description |
| --- | --- | --- |
| `https_reachable` | boolean | Whether the final response was served over HTTPS |
| `final_protocol` | string | Final protocol: `http` or `https` |
| `hsts` | boolean | Whether the `strict-transport-security` header is present |
| `hsts_max_age` | integer \| null | Parsed `max-age` value in seconds |
| `hsts_include_subdomains` | boolean | Whether `includeSubDomains` is set |
| `hsts_preload` | boolean | Whether `preload` is set |
| `certificate` | object \| null | Certificate metadata from CertSpotter CT logs, or `null` when unavailable |

### Certificate Object

Certificate metadata is retrieved on a best-effort basis from CertSpotter CT logs. If the lookup fails or times out, `certificate` is `null` and the endpoint still returns successfully.

| Field | Type | Description |
| --- | --- | --- |
| `issuer` | string \| null | Certificate issuer name |
| `issuer_dn` | string \| null | Issuer distinguished name |
| `san` | string[] | Subject Alternative Names, limited to 50 entries |
| `not_before` | string \| null | Validity start date in ISO 8601 format |
| `not_after` | string \| null | Validity end date in ISO 8601 format |
| `days_until_expiry` | integer \| null | Days remaining until expiration |
| `revoked` | boolean \| null | Revocation status when provided |
| `source` | string | Data source, always `certspotter_ct` |

## Example Response

`GET /v1/domain/tech-stack?domain=vercel.com`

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
        "issuer_dn": "C=US, O=Let's Encrypt, CN=YR1",
        "san": ["*.vercel.com", "vercel.com"],
        "not_before": "2026-11-27T03:47:20.000Z",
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
      "Vercel": [
        "header: x-vercel-id",
        "header: x-vercel-cache",
        "header: server"
      ],
      "Next.js": [
        "header: x-powered-by",
        "header: x-nextjs-prerender",
        "header: x-nextjs-stale-time",
        "html: /_next/static/"
      ]
    }
  }
}
```

## Error Responses

**SSRF blocked (`422`)**

Returned when the hostname is blocked or resolves to a private or reserved address.

```json
{
  "success": false,
  "error": {
    "code": "SSRF_BLOCKED",
    "message": "Target resolves to a private/reserved IPv4 address",
    "details": {
      "hostname": "localtest.me",
      "ip": "127.0.0.1"
    }
  }
}
```

**Unresolvable domain (`422`)**

Returned when the domain has no A or AAAA records to fetch.

```json
{
  "success": false,
  "error": {
    "code": "UNRESOLVABLE_DOMAIN",
    "message": "Domain example.id has no A/AAAA records to fetch",
    "details": { "hostname": "example.id" }
  }
}
```

**Website timeout (`504`)**

```json
{
  "success": false,
  "error": {
    "code": "TARGET_TIMEOUT",
    "message": "Website fetch timed out",
    "details": { "timeout_ms": 4200 }
  }
}
```

**Website unreachable (`502`)**

```json
{
  "success": false,
  "error": {
    "code": "TARGET_UNREACHABLE",
    "message": "Failed to fetch target website: ...",
    "details": { "url": "https://example.com/" }
  }
}
```
