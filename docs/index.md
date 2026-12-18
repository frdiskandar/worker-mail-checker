# Domain Intelligence API

Domain Intelligence API is a REST API for domain-level intelligence. It covers three areas of analysis: email and DNS configuration, domain registration records retrieved through RDAP, and website technology detection. The API is built with Hono and TypeScript on Cloudflare Workers and can be accessed directly or through RapidAPI.

## Base URL

| Environment | Base URL |
| --- | --- |
| Production | `https://worker-mail-checker.<subdomain>.workers.dev` |
| RapidAPI | Proxy URL provided in the RapidAPI dashboard |
| Local development | `http://localhost:8787` |

## Endpoints

| Method | Endpoint | Documentation | Description |
| --- | --- | --- | --- |
| `GET` | `/v1/domain/email-intel` | [Email & DNS Intelligence](/dock/email-intel) | Mail provider detection, SPF, DMARC, DKIM, MX, deliverability, and risk analysis |
| `GET` | `/v1/domain/rdap` | [RDAP Domain Lookup](/dock/rdap) | Domain registration data from the IANA RDAP bootstrap |
| `GET` | `/v1/domain/tech-stack` | [Website Tech Stack](/dock/tech-stack) | CDN/WAF, hosting, CMS/framework, analytics detection, HSTS, and SSL metadata |
| `GET` | `/v1/domain/enrich` | [Domain Enrichment](/dock/enrich) | Combined execution of all three lookups with partial-success handling |

Utility endpoints such as `/health` are intended for internal monitoring and are not part of the public API documentation.

## Authentication

All `/v1/*` endpoints are protected by the `x-rapidapi-proxy-secret` header when the Worker runs in production mode.

- **Production**: The header is required and must match the configured `RAPIDAPI_PROXY_SECRET`. Requests without a valid header receive `401 UNAUTHORIZED`. If the secret is not configured, the API responds with `500 SERVER_MISCONFIGURED`.
- **Development**: Header validation is skipped when `ENVIRONMENT=development`, which is the default for `npm run dev`.
- **RapidAPI**: The header is injected automatically by the RapidAPI proxy for requests made through the marketplace.

```bash
curl "https://worker-mail-checker.<subdomain>.workers.dev/v1/domain/rdap?domain=example.com" \
  -H "x-rapidapi-proxy-secret: <RAPIDAPI_PROXY_SECRET>"
```

## Input Normalization and SSRF Protection

The `domain` parameter accepts a bare domain, a subdomain, a full URL, or an email address. The API extracts the hostname and normalizes it to the registrable root domain, including second-level suffixes such as `co.id` and platform suffixes such as `github.io` and `vercel.app`.

| User input | Normalized domain |
| --- | --- |
| `https://www.example.com/about` | `example.com` |
| `user@example.co.id` | `example.co.id` |
| `sub.domain.example.com.` | `example.com` |
| `WWW.Example.COM` | `example.com` |

IP literals and local or private hostnames are rejected with `422 SSRF_BLOCKED`. This includes `localhost`, `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10`, `::1`, `fc00::/7`, `fe80::/10`, and `metadata.google.internal`. For the tech-stack endpoint, every resolved IP is also checked, including after each redirect, and only HTTP/HTTPS on ports 80 and 443 is permitted.

## Response Format

Every response uses a consistent JSON envelope.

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

The `details` field is optional and provides additional context, such as invalid query parameters or the blocked hostname.

## HTTP Status Codes and Error Codes

| Status | Code | Description |
| --- | --- | --- |
| `400` | `INVALID_QUERY` | Missing required parameter, unknown or duplicate parameter, or invalid query format |
| `400` | `INVALID_INPUT` | The `domain` value is not a valid domain, URL, or email address |
| `401` | `UNAUTHORIZED` | Missing or invalid `x-rapidapi-proxy-secret` header in production |
| `404` | `DOMAIN_NOT_FOUND` | No registration record found in RDAP for the requested domain |
| `422` | `SSRF_BLOCKED` | Target is a private or local IP, a blocked hostname, or a non-standard URL |
| `422` | `RDAP_UNSUPPORTED_TLD` | The TLD has no RDAP service in the IANA bootstrap |
| `422` | `UNRESOLVABLE_DOMAIN` | The domain has no A or AAAA records to fetch |
| `422` | `TOO_MANY_REDIRECTS` | The target exceeded the maximum redirect limit |
| `502` | `DNS_UPSTREAM_ERROR` | DNS-over-HTTPS upstream failure |
| `502` | `RDAP_UPSTREAM_ERROR` | RDAP registry returned an error |
| `502` | `TARGET_UNREACHABLE` | The target website could not be fetched |
| `502` | `ALL_LOOKUPS_FAILED` | All enrichment lookups failed |
| `504` | `DNS_TIMEOUT` / `RDAP_TIMEOUT` / `TARGET_TIMEOUT` | Upstream lookup or website fetch timed out |
| `500` | `SERVER_MISCONFIGURED` | RapidAPI proxy secret is not configured in production |
| `500` | `INTERNAL_ERROR` | Unexpected server error |

## Data Types and Conventions

- Boolean fields are always returned as JSON booleans (`true` or `false`).
- Fields that are not available are returned as `null` rather than omitted, unless otherwise noted.
- Timestamps use ISO 8601 format in UTC.
- Query parameters are validated strictly. Unknown parameters and duplicate keys are rejected with `400 INVALID_QUERY`.

## Scoring Summary

- **Deliverability score**: MX valid (+30); SPF `-all` (+25), `~all` (+20), `?all` (+10), or no `all` mechanism (+5); DMARC `reject` (+25), `quarantine` (+20), or `none` (+10); detectable DKIM record (+20). Total is capped at 0–100.
- **Risk score**: disposable (+50); free email provider (+10); missing, invalid, or null MX (+30); email forwarder (+5); wildcard DNS (+10); missing or invalid SPF (+15), `+all` (+20), or `?all` (+5); missing or invalid DMARC (+15) or `none` (+10); no detectable DKIM (+5). Total is capped at 0–100.
- **Deliverability readiness**: `true` when a valid MX exists, SPF is valid and enforced (`-all` or `~all`), and DMARC is valid and enforced (`reject` or `quarantine`). DKIM detection affects the score but does not block readiness because selector names are frequently randomized.
