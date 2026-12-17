import { AppError, isAbortLikeError } from './errors'
import { normalizeHost } from './domain-utils'

export const DNS_TYPE = {
  A: 1,
  NS: 2,
  CNAME: 5,
  MX: 15,
  TXT: 16,
  AAAA: 28,
} as const

export type DnsTypeName = keyof typeof DNS_TYPE

export type DnsRecord = {
  name: string
  type: number
  TTL: number
  data: string
}

type DohResponse = {
  Status: number
  Answer?: DnsRecord[]
}

type CacheEntry = {
  expiresAt: number
  records: DnsRecord[]
}

const CACHE_MAX_ENTRIES = 500
const cache = new Map<string, CacheEntry>()
const inFlight = new Map<string, Promise<DnsRecord[]>>()

const DOH_ENDPOINTS = [
  'https://cloudflare-dns.com/dns-query',
  'https://dns.google/resolve',
]

function cacheGet(key: string): DnsRecord[] | null {
  const entry = cache.get(key)
  if (!entry) return null
  if (entry.expiresAt <= Date.now()) {
    cache.delete(key)
    return null
  }
  return entry.records
}

function cacheSet(key: string, records: DnsRecord[], ttlSeconds: number): void {
  if (cache.size >= CACHE_MAX_ENTRIES) {
    // Simple eviction: drop the oldest inserted key.
    const firstKey = cache.keys().next().value
    if (firstKey !== undefined) cache.delete(firstKey)
  }
  cache.set(key, { expiresAt: Date.now() + ttlSeconds * 1000, records })
}

async function fetchDohEndpoint(endpoint: string, name: string, type: number, timeoutMs: number): Promise<DnsRecord[]> {
  const url = `${endpoint}?name=${encodeURIComponent(name)}&type=${type}`
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)
  try {
    const res = await fetch(url, {
      headers: { accept: 'application/dns-json' },
      signal: controller.signal,
    })
    if (!res.ok) {
      throw new AppError(502, 'DNS_UPSTREAM_ERROR', `DNS-over-HTTPS upstream returned HTTP ${res.status}`)
    }
    const data = (await res.json()) as DohResponse
    if (typeof data?.Status !== 'number') {
      throw new AppError(502, 'DNS_UPSTREAM_ERROR', 'DNS-over-HTTPS upstream returned an invalid response')
    }
    if (data.Status === 3) {
      // NXDOMAIN — valid empty answer.
      return []
    }
    if (data.Status !== 0) {
      throw new AppError(502, 'DNS_UPSTREAM_ERROR', `DNS query failed with status ${data.Status}`)
    }
    return (data.Answer ?? []).filter(
      (record) =>
        record &&
        typeof record.data === 'string' &&
        typeof record.type === 'number' &&
        typeof record.name === 'string',
    )
  } finally {
    clearTimeout(timer)
  }
}

/**
 * Query DNS via DNS-over-HTTPS (Cloudflare primary, Google fallback).
 * NXDOMAIN returns an empty array. Timeouts throw 504, upstream failures 502.
 */
export async function queryDns(name: string, type: DnsTypeName, timeoutMs = 3000): Promise<DnsRecord[]> {
  const host = normalizeHost(name)
  const typeCode = DNS_TYPE[type]
  const key = `${typeCode}:${host}`

  const cached = cacheGet(key)
  if (cached) return cached

  const pending = inFlight.get(key)
  if (pending) return pending

  const task = (async () => {
    let lastError: unknown = null
    let timedOut = false

    for (const endpoint of DOH_ENDPOINTS) {
      try {
        const records = await fetchDohEndpoint(endpoint, host, typeCode, timeoutMs)
        const minTtl = records.reduce((min, r) => Math.min(min, typeof r.TTL === 'number' ? r.TTL : 60), 300)
        const ttl = records.length === 0 ? 30 : Math.max(15, Math.min(300, minTtl))
        cacheSet(key, records, ttl)
        return records
      } catch (err) {
        lastError = err
        if (isAbortLikeError(err)) timedOut = true
      }
    }

    if (timedOut) {
      throw new AppError(504, 'DNS_TIMEOUT', `DNS query for ${host} (${type}) timed out`)
    }
    if (lastError instanceof AppError) throw lastError
    throw new AppError(502, 'DNS_UPSTREAM_ERROR', `DNS query for ${host} (${type}) failed`)
  })()

  inFlight.set(key, task)
  try {
    return await task
  } finally {
    inFlight.delete(key)
  }
}

function unescapeDnsText(value: string): string {
  return value
    .replace(/\\(\d{3})/g, (_, digits: string) => String.fromCharCode(Number(digits)))
    .replace(/\\(.)/g, '$1')
}

export function decodeTxtData(data: string): string {
  const raw = data.trim()
  const chunks: string[] = []
  const re = /"((?:\\.|[^"\\])*)"/g
  let match: RegExpExecArray | null
  while ((match = re.exec(raw)) !== null) {
    chunks.push(unescapeDnsText(match[1]!))
  }
  if (chunks.length > 0) return chunks.join('')
  return unescapeDnsText(raw.replace(/^"|"$/g, ''))
}

/** Decoded TXT records at a name. CNAME chains are followed by the DoH resolver. */
export async function getTxtRecords(name: string, timeoutMs = 3000): Promise<string[]> {
  const records = await queryDns(name, 'TXT', timeoutMs)
  return records
    .filter((r) => r.type === DNS_TYPE.TXT)
    .map((r) => decodeTxtData(r.data))
    .map((v) => v.trim())
    .filter((v) => v.length > 0)
}

export type MxRecord = {
  priority: number
  host: string
}

export async function getMxRecords(name: string, timeoutMs = 3000): Promise<MxRecord[]> {
  const records = await queryDns(name, 'MX', timeoutMs)
  const out: MxRecord[] = []
  for (const record of records) {
    if (record.type !== DNS_TYPE.MX) continue
    const parts = record.data.trim().split(/\s+/)
    if (parts.length < 2) continue
    const priority = Number(parts[0])
    if (!Number.isFinite(priority)) continue
    const rawHost = parts.slice(1).join(' ')
    const host = normalizeHost(rawHost)
    out.push({ priority, host: host === '' ? '.' : host })
  }
  return out.sort((a, b) => a.priority - b.priority)
}

export type ResolvedAddresses = {
  ipv4: string[]
  ipv6: string[]
}

export async function resolveAddresses(name: string, timeoutMs = 2500): Promise<ResolvedAddresses> {
  const [aRecords, aaaaRecords] = await Promise.all([
    queryDns(name, 'A', timeoutMs),
    queryDns(name, 'AAAA', timeoutMs),
  ])
  const ipv4 = [...new Set(aRecords.filter((r) => r.type === DNS_TYPE.A).map((r) => r.data.trim()))]
  const ipv6 = [...new Set(aaaaRecords.filter((r) => r.type === DNS_TYPE.AAAA).map((r) => r.data.trim()))]
  return { ipv4, ipv6 }
}

/**
 * Follow CNAME chain for a hostname (up to 5 hops). Returns the chain of
 * target hostnames (excluding the starting hostname).
 */
export async function getCnameChain(host: string, timeoutMs = 2000): Promise<string[]> {
  const chain: string[] = []
  let current = normalizeHost(host)
  const visited = new Set<string>([current])
  const deadline = Date.now() + Math.min(4000, Math.max(1500, timeoutMs * 2))

  for (let hop = 0; hop < 5; hop++) {
    const remaining = deadline - Date.now()
    if (remaining <= 200) break
    let records: DnsRecord[]
    try {
      records = await queryDns(current, 'CNAME', Math.min(timeoutMs, remaining))
    } catch {
      break
    }
    const targets = records
      .filter((r) => r.type === DNS_TYPE.CNAME)
      .map((r) => normalizeHost(r.data))
      .filter((t) => t.length > 0)

    let advanced = false
    for (const target of targets) {
      if (!visited.has(target)) {
        visited.add(target)
        chain.push(target)
        current = target
        advanced = true
      }
    }
    if (!advanced) break
  }

  return chain
}
