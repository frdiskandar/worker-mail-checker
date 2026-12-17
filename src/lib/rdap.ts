import { AppError, isAbortLikeError, errorToMessage } from './errors'
import { normalizeHost, uniqueStrings } from './domain-utils'

const IANA_BOOTSTRAP_URL = 'https://data.iana.org/rdap/dns.json'
const BOOTSTRAP_TTL_MS = 24 * 60 * 60 * 1000
const RDAP_TIMEOUT_MS = 6000

type BootstrapMap = Map<string, string[]>

let bootstrapCache: { expiresAt: number; map: BootstrapMap } | null = null
let bootstrapInFlight: Promise<BootstrapMap> | null = null

async function fetchBootstrap(): Promise<BootstrapMap> {
  if (bootstrapCache && bootstrapCache.expiresAt > Date.now()) {
    return bootstrapCache.map
  }
  if (bootstrapInFlight) return bootstrapInFlight

  const task = (async () => {
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), 8000)
    try {
      const res = await fetch(IANA_BOOTSTRAP_URL, {
        headers: { accept: 'application/json' },
        signal: controller.signal,
      })
      if (!res.ok) {
        throw new AppError(502, 'RDAP_BOOTSTRAP_ERROR', `IANA RDAP bootstrap returned HTTP ${res.status}`)
      }
      const data = (await res.json()) as { services?: unknown }
      if (!data || !Array.isArray(data.services)) {
        throw new AppError(502, 'RDAP_BOOTSTRAP_ERROR', 'IANA RDAP bootstrap response is malformed')
      }

      const map: BootstrapMap = new Map()
      for (const service of data.services) {
        if (!Array.isArray(service) || service.length < 2) continue
        const tlds = service[0]
        const urls = service[1]
        if (!Array.isArray(tlds) || !Array.isArray(urls)) continue

        const cleanedUrls = urls
          .filter((u): u is string => typeof u === 'string' && /^https?:\/\//i.test(u))
          .map((u) => (u.endsWith('/') ? u : `${u}/`))
          // Prefer HTTPS endpoints when both are published.
          .sort((a, b) => Number(b.startsWith('https://')) - Number(a.startsWith('https://')))

        if (cleanedUrls.length === 0) continue
        for (const tld of tlds) {
          if (typeof tld !== 'string') continue
          const key = tld.toLowerCase().replace(/^\./, '')
          if (key) map.set(key, cleanedUrls)
        }
      }
      if (map.size === 0) {
        throw new AppError(502, 'RDAP_BOOTSTRAP_ERROR', 'IANA RDAP bootstrap contained no services')
      }

      bootstrapCache = { expiresAt: Date.now() + BOOTSTRAP_TTL_MS, map }
      return map
    } catch (err) {
      if (isAbortLikeError(err)) {
        throw new AppError(504, 'RDAP_BOOTSTRAP_TIMEOUT', 'IANA RDAP bootstrap request timed out')
      }
      if (err instanceof AppError) throw err
      throw new AppError(502, 'RDAP_BOOTSTRAP_ERROR', `Failed to fetch IANA RDAP bootstrap: ${errorToMessage(err)}`)
    } finally {
      clearTimeout(timer)
    }
  })()

  bootstrapInFlight = task
  try {
    return await task
  } finally {
    bootstrapInFlight = null
  }
}

// ---------------------------------------------------------------------------
// RDAP helpers
// ---------------------------------------------------------------------------

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function vcardFn(entity: Record<string, unknown>): string | null {
  const vcard = entity.vcardArray
  if (!Array.isArray(vcard) || vcard.length < 2) return null
  const properties = vcard[1]
  if (!Array.isArray(properties)) return null
  for (const property of properties) {
    if (!Array.isArray(property)) continue
    if (String(property[0]).toLowerCase() === 'fn') {
      const value = property[3]
      if (typeof value === 'string' && value.trim()) return value.trim()
    }
  }
  return null
}

function findRegistrarName(entities: unknown, depth = 0): string | null {
  if (!Array.isArray(entities) || depth > 3) return null

  for (const entity of entities) {
    if (!isRecord(entity)) continue
    const roles = Array.isArray(entity.roles) ? entity.roles.map((r) => String(r).toLowerCase()) : []
    if (roles.includes('registrar')) {
      const fn = vcardFn(entity)
      if (fn) return fn
      if (typeof entity.handle === 'string' && entity.handle.trim()) return entity.handle.trim()
    }
  }

  for (const entity of entities) {
    if (!isRecord(entity)) continue
    const nested = findRegistrarName(entity.entities, depth + 1)
    if (nested) return nested
  }
  return null
}

function parseDateToIso(value: unknown): string | null {
  if (typeof value !== 'string' || !value.trim()) return null
  const ms = Date.parse(value.trim())
  if (!Number.isFinite(ms)) return null
  return new Date(ms).toISOString()
}

function normalizeStatusFlag(raw: string): string {
  return raw
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toLowerCase()
    .replace(/[\s-]+/g, '_')
    .replace(/_+/g, '_')
    .replace(/^_+|_+$/g, '')
}

function extractNameservers(value: unknown): string[] {
  if (!Array.isArray(value)) return []
  const names: string[] = []
  for (const item of value) {
    if (typeof item === 'string') {
      const host = normalizeHost(item)
      if (host) names.push(host)
      continue
    }
    if (!isRecord(item)) continue
    const rawName = item.ldhName ?? item.unicodeName ?? item.name
    if (typeof rawName === 'string') {
      const host = normalizeHost(rawName)
      if (host) names.push(host)
    }
  }
  return uniqueStrings(names).sort()
}

function extractEvents(value: unknown): Map<string, string> {
  const out = new Map<string, string>()
  if (!Array.isArray(value)) return out
  for (const event of value) {
    if (!isRecord(event)) continue
    const action = typeof event.eventAction === 'string' ? event.eventAction.trim().toLowerCase() : ''
    const date = parseDateToIso(event.eventDate)
    if (!action || !date) continue
    if (!out.has(action)) out.set(action, date)
  }
  return out
}

export type RdapResult = {
  domain: string
  tld: string
  rdap_server: string
  handle: string | null
  registrar: string | null
  created_at: string | null
  updated_at: string | null
  expires_at: string | null
  domain_age_days: number | null
  days_until_expiry: number | null
  nameservers: string[]
  dnssec_enabled: boolean | null
  status_flags: string[]
  is_newly_registered: boolean | null
  is_expiring_soon: boolean | null
  is_expired: boolean | null
}

const DAY_MS = 24 * 60 * 60 * 1000

async function fetchRdapDomain(
  domain: string,
  timeoutMs = RDAP_TIMEOUT_MS,
): Promise<{ data: Record<string, unknown>; tld: string; baseUrl: string }> {
  const tld = domain.split('.').pop()?.toLowerCase() ?? ''
  if (!tld) {
    throw new AppError(400, 'INVALID_INPUT', 'could not determine TLD for domain')
  }

  const bootstrap = await fetchBootstrap()
  const baseUrls = bootstrap.get(tld)
  if (!baseUrls || baseUrls.length === 0) {
    throw new AppError(422, 'RDAP_UNSUPPORTED_TLD', `RDAP is not available for the .${tld} TLD`, { tld })
  }

  const baseUrl = baseUrls[0]!
  const url = `${baseUrl}domain/${encodeURIComponent(domain)}`

  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)
  let res: Response
  try {
    res = await fetch(url, {
      headers: {
        accept: 'application/rdap+json, application/json',
        'user-agent': 'worker-mail-checker/1.0 (+https://workers.dev)',
      },
      signal: controller.signal,
    })
  } catch (err) {
    if (isAbortLikeError(err)) {
      throw new AppError(504, 'RDAP_TIMEOUT', `RDAP lookup for ${domain} timed out`, { rdap_server: baseUrl })
    }
    throw new AppError(502, 'RDAP_UPSTREAM_ERROR', `RDAP lookup failed: ${errorToMessage(err)}`, {
      rdap_server: baseUrl,
    })
  } finally {
    clearTimeout(timer)
  }

  if (res.status === 404) {
    throw new AppError(404, 'DOMAIN_NOT_FOUND', `No RDAP record found for ${domain}`, {
      domain,
      rdap_server: baseUrl,
    })
  }
  if (res.status === 429) {
    throw new AppError(502, 'RDAP_RATE_LIMITED', 'RDAP registry rate limit reached; try again later', {
      rdap_server: baseUrl,
      upstream_status: 429,
    })
  }
  if (!res.ok) {
    throw new AppError(502, 'RDAP_UPSTREAM_ERROR', `RDAP registry returned HTTP ${res.status}`, {
      rdap_server: baseUrl,
      upstream_status: res.status,
    })
  }

  let data: unknown
  try {
    data = await res.json()
  } catch {
    throw new AppError(502, 'RDAP_INVALID_RESPONSE', 'RDAP registry returned invalid JSON', {
      rdap_server: baseUrl,
    })
  }
  if (!isRecord(data)) {
    throw new AppError(502, 'RDAP_INVALID_RESPONSE', 'RDAP registry returned a malformed object', {
      rdap_server: baseUrl,
    })
  }

  return { data, tld, baseUrl }
}

/**
 * Best-effort "last changed" timestamp from RDAP. Returns null when the TLD
 * has no RDAP service, the lookup fails, or the event is absent.
 */
export async function getRdapLastChangedAt(domain: string, timeoutMs = 3000): Promise<string | null> {
  try {
    const { data } = await fetchRdapDomain(domain, timeoutMs)
    const events = extractEvents(data.events)
    return events.get('last changed') ?? events.get('last update of rdap database') ?? null
  } catch {
    return null
  }
}

export async function getRdapIntel(domain: string): Promise<RdapResult> {
  const { data, tld, baseUrl } = await fetchRdapDomain(domain)

  const events = extractEvents(data.events)
  const createdAt = events.get('registration') ?? null
  const updatedAt = events.get('last changed') ?? events.get('last update of rdap database') ?? null
  const expiresAt = events.get('expiration') ?? null

  const now = Date.now()
  let domainAgeDays: number | null = null
  if (createdAt) {
    const createdMs = Date.parse(createdAt)
    if (Number.isFinite(createdMs)) {
      domainAgeDays = Math.floor((now - createdMs) / DAY_MS)
    }
  }
  let daysUntilExpiry: number | null = null
  if (expiresAt) {
    const expiresMs = Date.parse(expiresAt)
    if (Number.isFinite(expiresMs)) {
      daysUntilExpiry = Math.ceil((expiresMs - now) / DAY_MS)
    }
  }

  const statusRaw = Array.isArray(data.status) ? data.status : []
  const statusFlags = uniqueStrings(
    statusRaw
      .filter((s): s is string => typeof s === 'string')
      .map(normalizeStatusFlag)
      .filter(Boolean),
  )

  const secureDns = isRecord(data.secureDNS) ? data.secureDNS : null
  const dnssecEnabled =
    secureDns && typeof secureDns.delegationSigned === 'boolean' ? secureDns.delegationSigned : null

  const handle = typeof data.handle === 'string' && data.handle.trim() ? data.handle.trim() : null

  return {
    domain,
    tld,
    rdap_server: baseUrl,
    handle,
    registrar: findRegistrarName(data.entities),
    created_at: createdAt,
    updated_at: updatedAt,
    expires_at: expiresAt,
    domain_age_days: domainAgeDays,
    days_until_expiry: daysUntilExpiry,
    nameservers: extractNameservers(data.nameservers),
    dnssec_enabled: dnssecEnabled,
    status_flags: statusFlags,
    is_newly_registered: domainAgeDays !== null ? domainAgeDays >= 0 && domainAgeDays < 30 : null,
    is_expiring_soon: daysUntilExpiry !== null ? daysUntilExpiry >= 0 && daysUntilExpiry <= 30 : null,
    is_expired: daysUntilExpiry !== null ? daysUntilExpiry < 0 : null,
  }
}
