# Email & DNS Intelligence

`GET /v1/domain/email-intel`

## Purpose

This endpoint analyzes the email configuration of a domain using publicly available DNS records. It identifies the mail provider from MX hosts, recursive SPF include chains, TXT verification records, and DKIM selectors. It also parses SPF and DMARC policies, validates DKIM records while filtering wildcard DNS responses, and computes deliverability and risk scores.

## Query Parameters

| Parameter | Required | Type | Description |
| --- | --- | --- | --- |
| `domain` | Yes | string | Domain, subdomain, URL, or email address. Normalized to the registrable root domain. |
| `dkim_selector` | No | string | One to five additional DKIM selectors separated by commas, for example `google,resend`. |

Unknown parameters are rejected with `400 INVALID_QUERY`. Duplicate parameters are also rejected.

## Example Requests

```bash
# Domain
curl "http://localhost:8787/v1/domain/email-intel?domain=resend.com"

# Full URL (normalized to example.com)
curl "http://localhost:8787/v1/domain/email-intel?domain=https://www.example.com/about"

# Email address (normalized to example.id)
curl "http://localhost:8787/v1/domain/email-intel?domain=user@example.id"

# Additional DKIM selectors
curl "http://localhost:8787/v1/domain/email-intel?domain=resend.com&dkim_selector=resend,google"
```

## Response Fields

All fields below are located inside the `data` object.

| Field | Type | Description |
| --- | --- | --- |
| `input` | string | Original value provided by the user |
| `domain` | string | Normalized root domain |
| `wildcard_dns` | boolean | Whether wildcard DNS responses were detected |
| `is_free_provider` | boolean | Whether the domain belongs to a free email provider |
| `is_disposable` | boolean | Whether the domain belongs to a disposable email service |
| `email_forwarder` | boolean | Whether MX records point to an email forwarding or alias relay service |
| `risk` | integer | Risk score from 0 to 100. Higher values indicate greater risk. |
| `has_valid_mx` | boolean | Whether at least one valid MX record exists |
| `is_deliverable_ready` | boolean | Whether MX, SPF, and DMARC meet the readiness criteria |
| `deliverability_score` | integer | Deliverability score from 0 to 100 |
| `deliverability_issues` | string[] | Issues that reduce deliverability readiness |
| `mx_host` | string \| null | MX host with the lowest priority value |
| `mx_ip` | string \| null | IPv4 address of `mx_host`, falling back to IPv6 when no A record exists |
| `mx_info` | string \| null | Description of the primary MX record and its priority |
| `last_changed_at` | string \| null | RDAP `last changed` timestamp in ISO 8601 format |
| `provider` | object | Provider detection result: `primary`, `confidence`, and `detected[]` |
| `mx` | object | `records[]` containing `priority` and `host`, plus `null_mx` |
| `spf` | object | SPF evaluation: `present`, `raw`, `valid`, `policy`, `includes[]`, `redirect`, `lookup_count`, `include_chain[]`, `issues[]` |
| `dmarc` | object | DMARC evaluation: `present`, `raw`, `valid`, `policy`, `subdomain_policy`, `pct`, `rua[]`, `ruf[]`, `issues[]` |
| `dkim` | object | DKIM evaluation: `found`, `selectors_checked[]`, `selectors_found[]`, `wildcard_filtered_selectors[]` |
| `txt_records` | string[] | TXT records on the apex domain, limited to 30 entries |

### Provider Detection

The `provider.detected` array contains every matching provider with a score and supporting evidence. Evidence may reference MX hosts, SPF includes, TXT verification records, DKIM selectors, or DKIM CNAME targets. Providers with an MX match receive 50 points, SPF include 25, TXT verification 20, DKIM selector 30, and DKIM CNAME 35. Confidence is `high` at 50 points or more, `medium` at 25 or more, and `low` below 25.

Supported providers include Google Workspace, Microsoft 365, Resend, Postmark, SendGrid, Mailgun, Zoho, Proton, Amazon SES, Mandrill, Brevo, Fastmail, Yahoo, Apple iCloud, and Cloudflare Email Routing. When a genuine Resend DKIM record is detected, generic Amazon SES records are suppressed because Resend delivers through Amazon SES infrastructure.

### Wildcard DNS and DKIM Validation

The API probes random labels such as `<random>._domainkey.<domain>` and `<random>.<domain>` to detect wildcard DNS behavior. A selector is counted as valid only when it contains an actual public key (`p=...`), its record is not identical to a wildcard response, and its key is not reused across multiple selectors. Selectors rejected by these checks are listed in `wildcard_filtered_selectors`.

## Scoring Rules

**Deliverability score**

| Signal | Points |
| --- | --- |
| Valid MX present | +30 |
| SPF `-all` | +25 |
| SPF `~all` | +20 |
| SPF `?all` | +10 |
| SPF with no `all` mechanism | +5 |
| DMARC `reject` | +25 |
| DMARC `quarantine` | +20 |
| DMARC `none` | +10 |
| DKIM detected | +20 |

**Risk score**

| Signal | Points |
| --- | --- |
| Disposable domain | +50 |
| Free email provider | +10 |
| Missing, invalid, or null MX | +30 |
| Email forwarder | +5 |
| Wildcard DNS | +10 |
| SPF missing or invalid | +15 |
| SPF `+all` | +20 |
| SPF `?all` | +5 |
| DMARC missing or invalid | +15 |
| DMARC `none` | +10 |
| No detectable DKIM record | +5 |

Both scores are clamped to the range 0–100.

## Example Response

The following example shows a successful response for `GET /v1/domain/email-intel?domain=resend.com`. Some lists are shortened for readability.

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
            "mx: alt1.aspmx.l.google.com",
            "spf include: _spf.google.com",
            "dkim selector: google"
          ]
        },
        {
          "name": "Resend",
          "confidence": "medium",
          "score": 30,
          "evidence": ["dkim selector: resend"]
        }
      ]
    },
    "mx": {
      "records": [
        { "priority": 1, "host": "aspmx.l.google.com" },
        { "priority": 5, "host": "alt1.aspmx.l.google.com" }
      ],
      "null_mx": false
    },
    "spf": {
      "present": true,
      "raw": "v=spf1 include:_spf.google.com ~all",
      "valid": true,
      "policy": "~all",
      "includes": ["_spf.google.com"],
      "redirect": null,
      "lookup_count": 1,
      "include_chain": [
        {
          "domain": "_spf.google.com",
          "status": "ok",
          "policy": "~all",
          "includes": []
        }
      ],
      "issues": []
    },
    "dmarc": {
      "present": true,
      "raw": "v=DMARC1; p=reject;",
      "valid": true,
      "policy": "reject",
      "subdomain_policy": null,
      "pct": null,
      "rua": [],
      "ruf": [],
      "issues": []
    },
    "dkim": {
      "found": true,
      "selectors_checked": ["google", "selector1", "resend", "pm", "..."],
      "selectors_found": [
        {
          "selector": "resend",
          "record": "p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDD...IDAQAB",
          "key_present": true,
          "cname_targets": []
        },
        {
          "selector": "google",
          "record": "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCR...IDAQAB",
          "key_present": true,
          "cname_targets": []
        }
      ],
      "wildcard_filtered_selectors": []
    },
    "txt_records": [
      "google-site-verification=...",
      "v=spf1 include:_spf.google.com ~all"
    ]
  }
}
```

## Error Responses

**Blocked IP address (`422`)**

```json
{
  "success": false,
  "error": {
    "code": "SSRF_BLOCKED",
    "message": "IP address target is blocked by SSRF protection",
    "details": { "hostname": "127.0.0.1" }
  }
}
```

**Invalid query parameter (`400`)**

```json
{
  "success": false,
  "error": {
    "code": "INVALID_QUERY",
    "message": "Invalid query parameters",
    "details": [
      {
        "path": "dkim_selector",
        "message": "dkim_selector must be 1-5 comma-separated valid selector names"
      }
    ]
  }
}
```

**DNS timeout (`504`)**

```json
{
  "success": false,
  "error": {
    "code": "DNS_TIMEOUT",
    "message": "DNS query for example.com (MX) timed out"
  }
}
```
