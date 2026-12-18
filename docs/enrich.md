# Domain Enrichment

`GET /v1/domain/enrich`

## Purpose

This endpoint executes the email intelligence, RDAP, and tech stack lookups in parallel using `Promise.allSettled` and returns the combined result in a single response. It reduces round-trip latency compared with calling the three endpoints separately.

The endpoint follows a partial-success model. If one or two lookups fail, the response still uses HTTP 200 and includes the successful results. Failed lookups are returned as `null`, and their errors are described in `partial_errors`. If all three lookups fail, the endpoint does not return a misleading 200 response; it returns an error with status `502` or `504` and code `ALL_LOOKUPS_FAILED`.

## Query Parameters

| Parameter | Required | Type | Description |
| --- | --- | --- | --- |
| `domain` | Yes | string | Domain, subdomain, URL, or email address. Normalized to the registrable root domain. |

## Example Requests

```bash
# Domain
curl "http://localhost:8787/v1/domain/enrich?domain=example.com"

# Full URL (normalized to example.com)
curl "http://localhost:8787/v1/domain/enrich?domain=https://www.example.com/about"

# Email address (normalized to example.id)
curl "http://localhost:8787/v1/domain/enrich?domain=user@example.id"

# Production request with RapidAPI proxy secret
curl "https://worker-mail-checker.<subdomain>.workers.dev/v1/domain/enrich?domain=example.com" \
  -H "x-rapidapi-proxy-secret: <RAPIDAPI_PROXY_SECRET>"
```

## Response Fields

All fields below are located inside the `data` object.

| Field | Type | Description |
| --- | --- | --- |
| `input` | string | Original value provided by the user |
| `domain` | string | Normalized root domain |
| `email_intel` | object \| null | Email and DNS intelligence result. See [Email & DNS Intelligence](/dock/email-intel). |
| `rdap` | object \| null | RDAP registration data. See [RDAP Domain Lookup](/dock/rdap). |
| `tech_stack` | object \| null | Website technology detection result. See [Website Tech Stack](/dock/tech-stack). |
| `partial_errors` | object | Map of failed lookup names to `{ status, code, message, details? }`. Empty when all lookups succeed. |

The nested objects contain the same fields as their standalone endpoints, except for `input`, which is provided once at the top level of `data`. The keys used in `partial_errors` are `email_intel`, `rdap`, and `tech_stack`.

## Example Response

`GET /v1/domain/enrich?domain=example.com`

The nested objects below are shortened for readability. In an actual response, each contains the complete field set of its corresponding endpoint.

```json
{
  "success": true,
  "data": {
    "input": "example.com",
    "domain": "example.com",
    "email_intel": {
      "domain": "example.com",
      "wildcard_dns": true,
      "is_free_provider": false,
      "is_disposable": false,
      "email_forwarder": false,
      "risk": 45,
      "has_valid_mx": false,
      "is_deliverable_ready": false,
      "deliverability_score": 50,
      "mx_host": null,
      "mx_ip": null,
      "mx_info": null,
      "last_changed_at": "2026-08-14T08:01:43.000Z",
      "provider": { "primary": null, "confidence": null, "detected": [] },
      "mx": { "records": [], "null_mx": true },
      "spf": { "present": true, "policy": "-all", "valid": true },
      "dmarc": { "present": true, "policy": "reject", "valid": true },
      "dkim": { "found": false },
      "txt_records": []
    },
    "rdap": {
      "domain": "example.com",
      "tld": "com",
      "registrar": "RESERVED-Internet Assigned Numbers Authority",
      "created_at": "1995-08-14T04:00:00.000Z",
      "expires_at": "2027-08-13T04:00:00.000Z",
      "domain_age_days": 11447,
      "days_until_expiry": 240,
      "nameservers": [
        "elliott.ns.cloudflare.com",
        "hera.ns.cloudflare.com"
      ],
      "dnssec_enabled": true,
      "status_flags": [
        "client_delete_prohibited",
        "client_transfer_prohibited",
        "client_update_prohibited"
      ],
      "is_newly_registered": false,
      "is_expiring_soon": false,
      "is_expired": false
    },
    "tech_stack": {
      "domain": "example.com",
      "http_status": 200,
      "final_url": "https://example.com/",
      "redirect_chain": ["https://example.com/"],
      "title": "Example Domain",
      "favicon": "https://example.com/favicon.ico",
      "technologies": {
        "cdn_waf": ["Cloudflare"],
        "hosting_platform": [],
        "cms_framework": [],
        "analytics_marketing": []
      },
      "evidence": {
        "Cloudflare": ["header: cf-ray", "header: server"]
      },
      "ssl": {
        "https_reachable": true,
        "final_protocol": "https",
        "hsts": false,
        "certificate": {
          "issuer": "SSL.com",
          "not_after": "2027-02-22T23:53:08.000Z",
          "days_until_expiry": 68,
          "revoked": false,
          "source": "certspotter_ct"
        }
      }
    },
    "partial_errors": {}
  }
}
```

## Partial Success Example

In the following example, `tech_stack` failed because the domain has no A or AAAA records. The API still returns HTTP 200 with the successful `email_intel` and `rdap` results. The nested objects are shortened.

```json
{
  "success": true,
  "data": {
    "input": "example.id",
    "domain": "example.id",
    "email_intel": {
      "domain": "example.id",
      "has_valid_mx": false,
      "risk": 45
    },
    "rdap": {
      "domain": "example.id",
      "registrar": "PT Jagoan Hosting Indonesia",
      "domain_age_days": 223,
      "days_until_expiry": 142
    },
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

## Total Failure Example

When every lookup fails, the API returns status `504` if all failures were timeouts, or `502` otherwise. The error code is `ALL_LOOKUPS_FAILED`, and `error.details` contains the individual error for each lookup.

```json
{
  "success": false,
  "error": {
    "code": "ALL_LOOKUPS_FAILED",
    "message": "All enrichment lookups failed",
    "details": {
      "email_intel": {
        "status": 502,
        "code": "DNS_UPSTREAM_ERROR",
        "message": "DNS query for invalid.invalid (MX) failed"
      },
      "rdap": {
        "status": 422,
        "code": "RDAP_UNSUPPORTED_TLD",
        "message": "RDAP is not available for the .invalid TLD",
        "details": { "tld": "invalid" }
      },
      "tech_stack": {
        "status": 422,
        "code": "UNRESOLVABLE_DOMAIN",
        "message": "Domain invalid.invalid has no A/AAAA records to fetch",
        "details": { "hostname": "invalid.invalid" }
      }
    }
  }
}
```
