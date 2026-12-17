import { z } from 'zod'
import { AppError } from './errors'

// ---------------------------------------------------------------------------
// Zod schemas — strict: unknown query params are rejected with 400.
// ---------------------------------------------------------------------------

const inputString = z
  .string()
  .trim()
  .min(1, 'domain is required')
  .max(2048, 'domain input is too long (max 2048 characters)')

export const domainQuerySchema = z.strictObject({
  domain: inputString,
})

const selectorListPattern =
  /^[a-zA-Z0-9](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9])?(?:,[a-zA-Z0-9](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9])?){0,4}$/

export const emailIntelQuerySchema = z.strictObject({
  domain: inputString,
  dkim_selector: z
    .string()
    .trim()
    .min(1, 'dkim_selector must not be empty')
    .max(400, 'dkim_selector is too long')
    .regex(selectorListPattern, 'dkim_selector must be 1-5 comma-separated valid selector names')
    .optional(),
})

export function parseStrictQuery<T>(url: URL, schema: z.ZodType<T>): T {
  const raw: Record<string, string> = {}
  const keys = new Set<string>()

  for (const key of url.searchParams.keys()) {
    if (keys.has(key)) {
      throw new AppError(400, 'INVALID_QUERY', `Query parameter "${key}" must be provided only once`)
    }
    keys.add(key)
  }

  for (const key of keys) {
    raw[key] = url.searchParams.get(key) ?? ''
  }

  const result = schema.safeParse(raw)
  if (!result.success) {
    throw new AppError(
      400,
      'INVALID_QUERY',
      'Invalid query parameters',
      result.error.issues.map((issue) => ({
        path: issue.path.join('.') || '(root)',
        message: issue.message,
      })),
    )
  }
  return result.data
}

// ---------------------------------------------------------------------------
// Domain normalization
// ---------------------------------------------------------------------------

// Common multi-label public suffixes + private suffixes where the subdomain
// is itself the registrable root (e.g. foo.github.io).
const MULTI_LABEL_SUFFIXES = new Set([
  // ccTLD second-level registries
  'co.id', 'ac.id', 'go.id', 'or.id', 'web.id', 'my.id', 'biz.id', 'sch.id', 'net.id', 'mil.id', 'desa.id', 'ponpes.id',
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'ltd.uk', 'plc.uk', 'net.uk', 'sch.uk',
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp', 'ed.jp', 'gr.jp', 'lg.jp',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'asn.au', 'id.au',
  'com.br', 'net.br', 'org.br', 'gov.br', 'edu.br',
  'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn',
  'com.hk', 'edu.hk', 'gov.hk', 'idv.hk',
  'com.tw', 'org.tw', 'edu.tw', 'gov.tw',
  'com.sg', 'net.sg', 'org.sg', 'edu.sg', 'gov.sg',
  'com.my', 'net.my', 'org.my', 'edu.my', 'gov.my',
  'co.kr', 'or.kr', 'ne.kr', 'go.kr', 'ac.kr', 're.kr',
  'co.in', 'net.in', 'org.in', 'gen.in', 'firm.in', 'ind.in', 'ac.in', 'edu.in', 'gov.in', 'res.in',
  'co.nz', 'net.nz', 'org.nz', 'govt.nz', 'ac.nz',
  'co.za', 'org.za', 'net.za', 'gov.za', 'ac.za',
  'com.tr', 'net.tr', 'org.tr', 'gov.tr', 'edu.tr',
  'com.mx', 'org.mx', 'gob.mx', 'edu.mx',
  'com.ar', 'org.ar', 'gob.ar', 'gov.ar', 'edu.ar',
  'com.co', 'org.co', 'gov.co', 'edu.co',
  'co.th', 'or.th', 'ac.th', 'go.th', 'in.th',
  'com.ph', 'net.ph', 'org.ph', 'gov.ph', 'edu.ph',
  'com.vn', 'net.vn', 'org.vn', 'gov.vn', 'edu.vn',
  'co.ae', 'net.ae', 'org.ae', 'gov.ae', 'ac.ae',
  'com.sa', 'net.sa', 'org.sa', 'gov.sa', 'edu.sa',
  'com.eg', 'net.eg', 'org.eg', 'gov.eg', 'edu.eg',
  'com.ng', 'net.ng', 'org.ng', 'gov.ng', 'edu.ng',
  'co.ke', 'or.ke', 'ac.ke', 'go.ke',
  'com.pk', 'net.pk', 'org.pk', 'gov.pk', 'edu.pk',
  'com.bd', 'net.bd', 'org.bd', 'gov.bd', 'edu.bd',
  'com.ua', 'net.ua', 'org.ua', 'gov.ua', 'edu.ua',
  'com.pl', 'net.pl', 'org.pl', 'info.pl',
  'com.es', 'nom.es', 'org.es', 'gob.es', 'edu.es',
  'com.fr', 'asso.fr', 'nom.fr', 'prd.fr', 'gouv.fr',
  // private / platform suffixes (keep tenant label)
  'github.io', 'gitlab.io', 'vercel.app', 'now.sh', 'netlify.app', 'netlify.com',
  'pages.dev', 'workers.dev', 'web.app', 'firebaseapp.com', 'herokuapp.com',
  'onrender.com', 'blogspot.com', 'myshopify.com', 'wordpress.com', 'substack.com',
  'notion.site', 'framer.website', 'webflow.io', 'fly.dev', 'railway.app',
  'glitch.me', 'surge.sh', 'appspot.com', 'cloudfront.net',
])

export function extractRegistrableDomain(hostname: string): string {
  const labels = hostname.split('.').filter(Boolean)
  if (labels.length <= 2) return labels.join('.')
  const lastTwo = labels.slice(-2).join('.')
  if (MULTI_LABEL_SUFFIXES.has(lastTwo)) {
    return labels.slice(-3).join('.')
  }
  return lastTwo
}

// ---------------------------------------------------------------------------
// IPv4 / IPv6 SSRF checks
// ---------------------------------------------------------------------------

export function parseIPv4(ip: string): number | null {
  const parts = ip.split('.')
  if (parts.length !== 4) return null
  let value = 0
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null
    const n = Number(part)
    if (n > 255) return null
    if (part.length > 1 && part.startsWith('0')) return null
    value = value * 256 + n
  }
  return value
}

const BLOCKED_IPV4_RANGES: Array<[string, number]> = [
  // [base ip, prefix length]
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.88.99.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
]

function ipv4InCidr(ipNum: number, baseStr: string, prefix: number): boolean {
  const base = parseIPv4(baseStr)
  if (base === null) return false
  if (prefix === 0) return true
  const mask = (0xffffffff << (32 - prefix)) >>> 0
  return ((ipNum & mask) >>> 0) === ((base & mask) >>> 0)
}

export function isBlockedIPv4(ip: string): boolean {
  const n = parseIPv4(ip)
  if (n === null) return true
  for (const [base, prefix] of BLOCKED_IPV4_RANGES) {
    if (ipv4InCidr(n, base, prefix)) return true
  }
  return false
}

function expandIPv6(input: string): number[] | null {
  let ip = input.toLowerCase().trim()
  if (ip.startsWith('[') && ip.endsWith(']')) ip = ip.slice(1, -1)
  const zoneIndex = ip.indexOf('%')
  if (zoneIndex !== -1) ip = ip.slice(0, zoneIndex)
  if (!ip.includes(':')) return null

  // Handle embedded IPv4 at the end (e.g. ::ffff:127.0.0.1)
  if (ip.includes('.')) {
    const lastColon = ip.lastIndexOf(':')
    const v4Part = ip.slice(lastColon + 1)
    const v4 = parseIPv4(v4Part)
    if (v4 === null) return null
    const hi = (v4 >>> 16) & 0xffff
    const lo = v4 & 0xffff
    ip = `${ip.slice(0, lastColon + 1)}${hi.toString(16)}:${lo.toString(16)}`
  }

  const halves = ip.split('::')
  if (halves.length > 2) return null

  const parseSide = (side: string): number[] | null => {
    if (side === '') return []
    const pieces = side.split(':')
    const out: number[] = []
    for (const piece of pieces) {
      if (!/^[0-9a-f]{1,4}$/.test(piece)) return null
      out.push(parseInt(piece, 16))
    }
    return out
  }

  const head = parseSide(halves[0])
  if (!head) return null

  if (halves.length === 1) {
    return head.length === 8 ? head : null
  }

  const tail = parseSide(halves[1])
  if (!tail) return null
  const missing = 8 - head.length - tail.length
  if (missing < 1) return null
  return [...head, ...new Array<number>(missing).fill(0), ...tail]
}

export function isBlockedIPv6(ip: string): boolean {
  const groups = expandIPv6(ip)
  if (!groups) return true

  const g0 = groups[0]!
  const g1 = groups[1]!

  // IPv4-mapped (::ffff:0:0/96) or IPv4-compatible (::/96): validate embedded IPv4
  const firstFiveZero = groups.slice(0, 5).every((g) => g === 0)
  if (firstFiveZero && (groups[5] === 0xffff || groups[5] === 0)) {
    const embedded = `${groups[6]! >>> 8}.${groups[6]! & 0xff}.${groups[7]! >>> 8}.${groups[7]! & 0xff}`
    if (groups[5] === 0 && groups[6] === 0 && (groups[7] === 0 || groups[7] === 1)) return true
    return isBlockedIPv4(embedded)
  }

  // Only global unicast (2000::/3) is allowed; this blocks ::, ::1, fc00::/7,
  // fe80::/10, ff00::/8, 64:ff9b::/96, 100::/64, etc.
  if ((g0 & 0xe000) !== 0x2000) return true

  // Documentation prefix 2001:db8::/32
  if (g0 === 0x2001 && g1 === 0x0db8) return true
  // Teredo 2001::/32
  if (g0 === 0x2001 && g1 === 0x0000) return true
  // 6to4 2002::/16 — block conservatively
  if (g0 === 0x2002) return true

  return false
}

export type IpClassification = { isIp: boolean; blocked: boolean; version: 4 | 6 | null }

export function classifyIpLiteral(host: string): IpClassification {
  const h = host.toLowerCase().trim()
  if (h.startsWith('[') && h.endsWith(']')) {
    const inner = h.slice(1, -1)
    if (inner.includes(':')) {
      return { isIp: true, blocked: isBlockedIPv6(inner), version: 6 }
    }
    return { isIp: false, blocked: false, version: null }
  }
  if (/^[0-9.]+$/.test(h) && h.includes('.') && parseIPv4(h) !== null) {
    return { isIp: true, blocked: isBlockedIPv4(h), version: 4 }
  }
  if (h.includes(':') && expandIPv6(h) !== null) {
    return { isIp: true, blocked: isBlockedIPv6(h), version: 6 }
  }
  return { isIp: false, blocked: false, version: null }
}

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
  'instance-data.ec2.internal',
])

export function isBlockedHostname(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/\.+$/, '')
  if (!h) return true
  if (BLOCKED_HOSTNAMES.has(h)) return true
  if (h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal') || h.endsWith('.home.arpa') || h.endsWith('.localdomain')) {
    return true
  }
  return false
}

const DOMAIN_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/
const TLD_RE = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/

export function isValidDomainName(domain: string): boolean {
  if (!domain || domain.length > 253) return false
  if (domain.endsWith('.')) return false
  if (domain.includes('..')) return false
  const labels = domain.split('.')
  if (labels.length < 2) return false
  for (const label of labels) {
    if (!DOMAIN_LABEL_RE.test(label)) return false
  }
  const tld = labels[labels.length - 1]!
  if (!TLD_RE.test(tld)) return false
  return true
}

export type NormalizedInput = {
  input: string
  domain: string
}

/**
 * Accepts flexible user input (URL, email, bare domain, subdomain, with path,
 * port, trailing dot, etc.) and normalizes it to a registrable root domain.
 * Blocks IP literals and local/private hostnames to prevent SSRF.
 */
export function normalizeDomainInput(rawInput: string): NormalizedInput {
  const input = rawInput.trim()
  if (!input) {
    throw new AppError(400, 'INVALID_INPUT', 'domain is required')
  }
  if (input.length > 2048) {
    throw new AppError(400, 'INVALID_INPUT', 'domain input is too long')
  }
  if (/\s/.test(input)) {
    throw new AppError(400, 'INVALID_INPUT', 'domain input must not contain whitespace')
  }

  let hostname = ''
  const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(input)

  if (hasScheme) {
    let parsed: URL
    try {
      parsed = new URL(input)
    } catch {
      throw new AppError(400, 'INVALID_INPUT', 'input is not a valid URL or domain')
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new AppError(400, 'INVALID_INPUT', 'only http/https URLs are supported')
    }
    hostname = parsed.hostname
  } else if (input.includes('@') && !input.includes('/')) {
    // Email input: user@example.com
    const parts = input.split('@')
    if (parts.length !== 2 || !parts[0] || !parts[1]) {
      throw new AppError(400, 'INVALID_INPUT', 'input is not a valid email address')
    }
    const hostPart = parts[1]!
    try {
      hostname = new URL(`https://${hostPart}`).hostname
    } catch {
      throw new AppError(400, 'INVALID_INPUT', 'input is not a valid email address')
    }
  } else {
    // Bare domain / domain with path, query, port, or credentials.
    // Reject other schemes like javascript: or data: early.
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(input) && !/^[^:]+:\d+(?:[/?#]|$)/.test(input)) {
      throw new AppError(400, 'INVALID_INPUT', 'input must be a domain, URL, or email address')
    }
    try {
      hostname = new URL(`https://${input}`).hostname
    } catch {
      throw new AppError(400, 'INVALID_INPUT', 'input is not a valid domain, URL, or email address')
    }
  }

  hostname = hostname.toLowerCase().replace(/\.+$/, '')
  if (hostname.startsWith('www.')) {
    // Keep registrable extraction below; handled naturally for normal domains.
  }

  if (!hostname) {
    throw new AppError(400, 'INVALID_INPUT', 'could not extract a hostname from input')
  }

  // SSRF / unsafe host checks happen before domain extraction so that variants
  // like foo.localhost or 127.0.0.1.nip.io are rejected properly later (DNS
  // resolution is checked at fetch time for nip.io-style hosts).
  const ipInfo = classifyIpLiteral(hostname)
  if (ipInfo.isIp) {
    if (ipInfo.blocked) {
      throw new AppError(422, 'SSRF_BLOCKED', 'IP address target is blocked by SSRF protection', {
        hostname,
      })
    }
    throw new AppError(400, 'INVALID_INPUT', 'IP addresses are not supported; provide a domain name', {
      hostname,
    })
  }

  if (isBlockedHostname(hostname)) {
    throw new AppError(422, 'SSRF_BLOCKED', 'Local/private hostnames are blocked by SSRF protection', {
      hostname,
    })
  }

  const domain = extractRegistrableDomain(hostname)
  if (!isValidDomainName(domain)) {
    throw new AppError(400, 'INVALID_INPUT', 'input does not contain a valid domain name', {
      extracted_hostname: hostname,
    })
  }

  return { input, domain }
}
