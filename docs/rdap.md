# RDAP Domain Lookup

`GET /v1/domain/rdap`

## Purpose

This endpoint retrieves domain registration data directly from the authoritative registry through RDAP (Registration Data Access Protocol). It does not use WHOIS. The API resolves the appropriate RDAP server from the IANA bootstrap file (`https://data.iana.org/rdap/dns.json`, cached in memory for 24 hours) and normalizes registry responses into a consistent set of fields across TLDs.

The response includes the registrar, registration, update, and expiration dates, domain age, remaining days until expiration, nameservers, DNSSEC status, and normalized status flags.

## Query Parameters

| Parameter | Required | Type | Description |
| --- | --- | --- | --- |
| `domain` | Yes | string | Domain, subdomain, URL, or email address. Normalized to the registrable root domain. |

## Example Requests

```bash
# .id domain
curl "http://localhost:8787/v1/domain/rdap?domain=example.id"

# Full URL (normalized to example.com)
curl "http://localhost:8787/v1/domain/rdap?domain=https://www.example.com/about"

# Email address (normalized to example.id)
curl "http://localhost:8787/v1/domain/rdap?domain=user@example.id"

# Subdomain (normalized to example.id)
curl "http://localhost:8787/v1/domain/rdap?domain=api.example.id"
```

## Response Fields

All fields below are located inside the `data` object.

| Field | Type | Description |
| --- | --- | --- |
| `input` | string | Original value provided by the user |
| `domain` | string | Normalized root domain |
| `tld` | string | Top-level domain without the leading dot |
| `rdap_server` | string | Base URL of the RDAP server used for the lookup |
| `handle` | string \| null | Registry handle or identifier for the domain |
| `registrar` | string \| null | Registrar name |
| `created_at` | string \| null | Registration date in ISO 8601 format |
| `updated_at` | string \| null | Last update date in ISO 8601 format |
| `expires_at` | string \| null | Expiration date in ISO 8601 format |
| `domain_age_days` | integer \| null | Domain age in days |
| `days_until_expiry` | integer \| null | Days remaining until expiration. May be negative if already expired. |
| `nameservers` | string[] | Nameservers associated with the domain |
| `dnssec_enabled` | boolean \| null | DNSSEC delegation status when provided by the registry |
| `status_flags` | string[] | Domain status values normalized to snake_case, for example `client_transfer_prohibited` |
| `is_newly_registered` | boolean \| null | `true` when the domain is younger than 30 days |
| `is_expiring_soon` | boolean \| null | `true` when 0 to 30 days remain before expiration |
| `is_expired` | boolean \| null | `true` when the domain has passed its expiration date |

## Example Response

### .id domain

`GET /v1/domain/rdap?domain=example.id`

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

### .com domain

`GET /v1/domain/rdap?domain=example.com`

```json
{
  "success": true,
  "data": {
    "input": "example.com",
    "domain": "example.com",
    "tld": "com",
    "rdap_server": "https://rdap.verisign.com/com/v1/",
    "handle": "2336799_DOMAIN_COM-VRSN",
    "registrar": "RESERVED-Internet Assigned Numbers Authority",
    "created_at": "1995-08-14T04:00:00.000Z",
    "updated_at": "2026-08-14T08:01:43.000Z",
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
  }
}
```

## Error Responses

**Domain not found (`404`)**

Returned when the RDAP server does not have a registration record for the domain.

```json
{
  "success": false,
  "error": {
    "code": "DOMAIN_NOT_FOUND",
    "message": "No RDAP record found for nonexistent-domain-xyz-98765.com",
    "details": {
      "domain": "nonexistent-domain-xyz-98765.com",
      "rdap_server": "https://rdap.verisign.com/com/v1/"
    }
  }
}
```

**Unsupported TLD (`422`)**

Returned when the IANA bootstrap file does not list an RDAP service for the TLD.

```json
{
  "success": false,
  "error": {
    "code": "RDAP_UNSUPPORTED_TLD",
    "message": "RDAP is not available for the .io TLD",
    "details": { "tld": "io" }
  }
}
```

**RDAP timeout (`504`)**

```json
{
  "success": false,
  "error": {
    "code": "RDAP_TIMEOUT",
    "message": "RDAP lookup for example.com timed out",
    "details": { "rdap_server": "https://rdap.verisign.com/com/v1/" }
  }
}
```
