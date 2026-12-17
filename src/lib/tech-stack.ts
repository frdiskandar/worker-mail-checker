import { AppError, errorToMessage, isAbortLikeError } from './errors'
import { getCnameChain, resolveAddresses } from './dns'
import { hostMatchesSuffix, normalizeHost, truncate, uniqueStrings } from './domain-utils'
import { classifyIpLiteral, isBlockedHostname, isBlockedIPv4, isBlockedIPv6 } from './validation'

const FETCH_BUDGET_MS = 4200
const MAX_REDIRECTS = 5
const MAX_HTML_BYTES = 300_000
const MAX_CERT_BYTES = 300_000
const CERT_TIMEOUT_MS = 2500
const DAY_MS = 24 * 60 * 60 * 1000
const USER_AGENT = 'Mozilla/5.0 (compatible; MailCheckerBot/1.0; +https://workers.dev)'

// ---------------------------------------------------------------------------
// SSRF-safe target validation
// ---------------------------------------------------------------------------

async function validateTargetHost(hostname: string): Promise<void> {
  const host = normalizeHost(hostname)

  if (isBlockedHostname(host)) {
    throw new AppError(422, 'SSRF_BLOCKED', 'Target hostname is blocked by SSRF protection', { hostname: host })
  }

  const ipInfo = classifyIpLiteral(host)
  if (ipInfo.isIp) {
    throw new AppError(422, 'SSRF_BLOCKED', 'IP literal targets are not allowed', { hostname: host })
  }

  let addresses: { ipv4: string[]; ipv6: string[] }
  try {
    addresses = await resolveAddresses(host, 2500)
  } catch (err) {
    if (err instanceof AppError) throw err
    throw new AppError(502, 'DNS_UPSTREAM_ERROR', `Failed to resolve ${host}`)
  }

  if (addresses.ipv4.length === 0 && addresses.ipv6.length === 0) {
    throw new AppError(422, 'UNRESOLVABLE_DOMAIN', `Domain ${host} has no A/AAAA records to fetch`, {
      hostname: host,
    })
  }
  for (const ip of addresses.ipv4) {
    if (isBlockedIPv4(ip)) {
      throw new AppError(422, 'SSRF_BLOCKED', 'Target resolves to a private/reserved IPv4 address', {
        hostname: host,
        ip,
      })
    }
  }
  for (const ip of addresses.ipv6) {
    if (isBlockedIPv6(ip)) {
      throw new AppError(422, 'SSRF_BLOCKED', 'Target resolves to a private/reserved IPv6 address', {
        hostname: host,
        ip,
      })
    }
  }
}

async function validateFetchUrl(url: URL): Promise<void> {
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new AppError(422, 'SSRF_BLOCKED', 'Only http/https URLs are allowed', { url: url.toString() })
  }
  if (url.username || url.password) {
    throw new AppError(422, 'SSRF_BLOCKED', 'URLs with embedded credentials are not allowed', {
      url: url.toString(),
    })
  }
  const port = url.port ? Number(url.port) : url.protocol === 'https:' ? 443 : 80
  if (port !== 80 && port !== 443) {
    throw new AppError(422, 'SSRF_BLOCKED', 'Only standard HTTP/HTTPS ports (80/443) are allowed', {
      url: url.toString(),
    })
  }
  await validateTargetHost(url.hostname)
}

// ---------------------------------------------------------------------------
// Header snapshots & body reading
// ---------------------------------------------------------------------------

type HeaderSnapshot = {
  url: string
  status: number
  headers: Array<[string, string]>
  cookies: string[]
}

function snapshotHeaders(url: string, res: Response): HeaderSnapshot {
  const headers: Array<[string, string]> = []
  res.headers.forEach((value, key) => {
    headers.push([key.toLowerCase(), value])
  })

  let cookies: string[] = []
  const headersWithGetSetCookie = res.headers as Headers & { getSetCookie?: () => string[] }
  if (typeof headersWithGetSetCookie.getSetCookie === 'function') {
    try {
      cookies = headersWithGetSetCookie.getSetCookie()
    } catch {
      cookies = []
    }
  }
  if (cookies.length === 0) {
    const combined = res.headers.get('set-cookie')
    if (combined) {
      cookies = combined.split(/,(?=\s*[^;=,\s]+=)/)
    }
  }

  return { url, status: res.status, headers, cookies }
}

async function readTextWithLimit(res: Response, maxBytes: number): Promise<{ text: string; truncated: boolean }> {
  if (!res.body) return { text: '', truncated: false }

  const reader = res.body.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  let truncated = false

  try {
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      if (!value || value.byteLength === 0) continue

      const remaining = maxBytes - total
      if (remaining <= 0) {
        truncated = true
        await reader.cancel().catch(() => {})
        break
      }
      if (value.byteLength > remaining) {
        chunks.push(value.subarray(0, remaining))
        total += remaining
        truncated = true
        await reader.cancel().catch(() => {})
        break
      }
      chunks.push(value)
      total += value.byteLength
    }
  } finally {
    try {
      reader.releaseLock()
    } catch {
      // ignore
    }
  }

  const merged = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    merged.set(chunk, offset)
    offset += chunk.byteLength
  }
  return { text: new TextDecoder('utf-8', { fatal: false, ignoreBOM: false }).decode(merged), truncated }
}

// ---------------------------------------------------------------------------
// Safe HTTP fetch (manual redirect handling with SSRF checks on each hop)
// ---------------------------------------------------------------------------

type SiteFetchResult = {
  finalUrl: string
  status: number
  protocol: 'http' | 'https'
  visitedUrls: string[]
  snapshots: HeaderSnapshot[]
  html: string
  htmlTruncated: boolean
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308])

async function safeFetchFollowingRedirects(startUrl: URL, deadline: number): Promise<SiteFetchResult> {
  let current = startUrl
  const visitedUrls: string[] = [startUrl.toString()]
  const snapshots: HeaderSnapshot[] = []
  let redirects = 0

  while (true) {
    await validateFetchUrl(current)

    const remaining = deadline - Date.now()
    if (remaining <= 100) {
      throw new AppError(504, 'TARGET_TIMEOUT', 'Website fetch timed out', { timeout_ms: FETCH_BUDGET_MS })
    }

    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), remaining)

    try {
      let res: Response
      try {
        res = await fetch(current.toString(), {
          method: 'GET',
          redirect: 'manual',
          signal: controller.signal,
          headers: {
            'user-agent': USER_AGENT,
            accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'accept-language': 'en-US,en;q=0.9',
          },
        })
      } catch (err) {
        if (isAbortLikeError(err)) {
          throw new AppError(504, 'TARGET_TIMEOUT', 'Website fetch timed out', { timeout_ms: FETCH_BUDGET_MS })
        }
        throw new AppError(502, 'TARGET_UNREACHABLE', `Failed to fetch target website: ${errorToMessage(err)}`, {
          url: current.toString(),
        })
      }

      snapshots.push(snapshotHeaders(current.toString(), res))

      const location = res.headers.get('location')
      if (REDIRECT_STATUSES.has(res.status) && location) {
        try {
          await res.body?.cancel()
        } catch {
          // ignore
        }

        if (redirects >= MAX_REDIRECTS) {
          throw new AppError(502, 'TOO_MANY_REDIRECTS', `Target exceeded maximum redirects (${MAX_REDIRECTS})`, {
            last_url: current.toString(),
          })
        }

        let next: URL
        try {
          next = new URL(location, current)
        } catch {
          throw new AppError(502, 'INVALID_REDIRECT', 'Target returned an invalid redirect location', {
            location,
          })
        }

        redirects++
        visitedUrls.push(next.toString())
        current = next
        continue
      }

      const contentType = (res.headers.get('content-type') ?? '').toLowerCase()
      let html = ''
      let htmlTruncated = false
      if (
        !contentType ||
        /text\/html|application\/xhtml|text\/plain|application\/xml|text\/xml/.test(contentType)
      ) {
        const body = await readTextWithLimit(res, MAX_HTML_BYTES)
        html = body.text
        htmlTruncated = body.truncated
      } else {
        try {
          await res.body?.cancel()
        } catch {
          // ignore
        }
      }

      return {
        finalUrl: current.toString(),
        status: res.status,
        protocol: current.protocol === 'https:' ? 'https' : 'http',
        visitedUrls,
        snapshots,
        html,
        htmlTruncated,
      }
    } catch (err) {
      if (isAbortLikeError(err)) {
        throw new AppError(504, 'TARGET_TIMEOUT', 'Website fetch timed out', { timeout_ms: FETCH_BUDGET_MS })
      }
      throw err
    } finally {
      clearTimeout(timer)
    }
  }
}

async function fetchSite(domain: string, deadline: number): Promise<SiteFetchResult> {
  try {
    return await safeFetchFollowingRedirects(new URL(`https://${domain}/`), deadline)
  } catch (err) {
    if (
      err instanceof AppError &&
      ['TARGET_TIMEOUT', 'SSRF_BLOCKED', 'DNS_TIMEOUT', 'UNRESOLVABLE_DOMAIN', 'DNS_UPSTREAM_ERROR'].includes(err.code)
    ) {
      throw err
    }

    const remaining = deadline - Date.now()
    if (remaining < 1200) throw err

    try {
      return await safeFetchFollowingRedirects(new URL(`http://${domain}/`), deadline)
    } catch (httpErr) {
      if (httpErr instanceof AppError) throw httpErr
      throw err
    }
  }
}

// ---------------------------------------------------------------------------
// SSL certificate metadata (best-effort via CertSpotter CT logs)
// ---------------------------------------------------------------------------

type CertificateInfo = {
  issuer: string | null
  issuer_dn: string | null
  san: string[]
  not_before: string | null
  not_after: string | null
  days_until_expiry: number | null
  revoked: boolean | null
  source: 'certspotter_ct'
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function toIsoDate(value: unknown): string | null {
  if (typeof value !== 'string' || !value.trim()) return null
  const ms = Date.parse(value)
  if (!Number.isFinite(ms)) return null
  return new Date(ms).toISOString()
}

async function fetchCertificateInfo(domain: string): Promise<CertificateInfo | null> {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), CERT_TIMEOUT_MS)

  try {
    const url =
      'https://api.certspotter.com/v1/issuances?' +
      `domain=${encodeURIComponent(domain)}&include_subdomains=false&expand=issuer&expand=dns_names`

    const res = await fetch(url, {
      headers: { accept: 'application/json', 'user-agent': USER_AGENT },
      signal: controller.signal,
    })
    if (!res.ok) {
      try {
        await res.body?.cancel()
      } catch {
        // ignore
      }
      return null
    }

    const { text } = await readTextWithLimit(res, MAX_CERT_BYTES)
    const parsed = JSON.parse(text) as unknown
    if (!Array.isArray(parsed) || parsed.length === 0) return null

    const certs = parsed
      .filter(isRecord)
      .map((cert) => {
        const notAfter = toIsoDate(cert.not_after)
        const notBefore = toIsoDate(cert.not_before)
        const notAfterMs = notAfter ? Date.parse(notAfter) : NaN
        return {
          cert,
          notBefore,
          notAfter,
          notAfterMs: Number.isFinite(notAfterMs) ? notAfterMs : -Infinity,
          revoked: typeof cert.revoked === 'boolean' ? cert.revoked : null,
        }
      })
      .filter((entry) => entry.notAfter !== null)

    if (certs.length === 0) return null

    certs.sort((a, b) => {
      const revokedDiff = Number(Boolean(a.revoked)) - Number(Boolean(b.revoked))
      if (revokedDiff !== 0) return revokedDiff
      return b.notAfterMs - a.notAfterMs
    })

    const chosen = certs[0]!
    const issuerObj = isRecord(chosen.cert.issuer) ? chosen.cert.issuer : {}
    const issuerFriendly = typeof issuerObj.friendly_name === 'string' ? issuerObj.friendly_name : null
    const issuerDn = typeof issuerObj.name === 'string' ? issuerObj.name : null
    const san = Array.isArray(chosen.cert.dns_names)
      ? chosen.cert.dns_names.filter((n): n is string => typeof n === 'string').slice(0, 50)
      : []

    const notAfterMs = chosen.notAfter ? Date.parse(chosen.notAfter) : NaN

    return {
      issuer: issuerFriendly ?? issuerDn,
      issuer_dn: issuerDn,
      san,
      not_before: chosen.notBefore,
      not_after: chosen.notAfter,
      days_until_expiry: Number.isFinite(notAfterMs) ? Math.ceil((notAfterMs - Date.now()) / DAY_MS) : null,
      revoked: chosen.revoked,
      source: 'certspotter_ct',
    }
  } catch {
    return null
  } finally {
    clearTimeout(timer)
  }
}

// ---------------------------------------------------------------------------
// HTML parsing helpers
// ---------------------------------------------------------------------------

const NAMED_ENTITIES: Record<string, string> = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: ' ',
}

function decodeHtmlEntities(input: string): string {
  return input.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (match, code: string) => {
    const lower = code.toLowerCase()
    if (lower.startsWith('#x')) {
      const n = parseInt(lower.slice(2), 16)
      return Number.isFinite(n) && n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : match
    }
    if (lower.startsWith('#')) {
      const n = parseInt(lower.slice(1), 10)
      return Number.isFinite(n) && n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : match
    }
    return NAMED_ENTITIES[lower] ?? match
  })
}

function getHtmlAttr(tag: string, attrName: string): string | null {
  const re = new RegExp(`\\b${attrName}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'=<>` + '`' + `]+))`, 'i')
  const match = re.exec(tag)
  if (!match) return null
  return decodeHtmlEntities(match[1] ?? match[2] ?? match[3] ?? '').trim()
}

function extractTitle(html: string): string | null {
  if (!html) return null
  const match = /<title\b[^>]*>([\s\S]*?)<\/title>/i.exec(html)
  if (!match) return null
  const decoded = decodeHtmlEntities(match[1]!.replace(/<[^>]*>/g, ' '))
  const cleaned = decoded.replace(/\s+/g, ' ').trim()
  return cleaned ? truncate(cleaned, 300) : null
}

function extractMetaGenerator(html: string): string | null {
  const metaRe = /<meta\b[^>]*>/gi
  let count = 0
  let match: RegExpExecArray | null
  while ((match = metaRe.exec(html)) !== null) {
    if (++count > 200) break
    const tag = match[0]
    const name = getHtmlAttr(tag, 'name')?.toLowerCase()
    if (name === 'generator') {
      const content = getHtmlAttr(tag, 'content')
      if (content) return truncate(content, 120)
    }
  }
  return null
}

function extractFavicon(html: string, finalUrl: string): string {
  let fallback: string
  try {
    fallback = `${new URL(finalUrl).origin}/favicon.ico`
  } catch {
    fallback = ''
  }
  if (!html) return fallback

  const linkRe = /<link\b[^>]*>/gi
  let count = 0
  let match: RegExpExecArray | null
  while ((match = linkRe.exec(html)) !== null) {
    if (++count > 200) break
    const tag = match[0]
    const rel = getHtmlAttr(tag, 'rel')?.toLowerCase() ?? ''
    const relTokens = rel.split(/\s+/)
    if (!relTokens.includes('icon') && !rel.includes('shortcut icon') && !rel.includes('apple-touch-icon')) {
      continue
    }
    const href = getHtmlAttr(tag, 'href')
    if (!href || href.startsWith('data:')) continue
    try {
      return new URL(href, finalUrl).toString()
    } catch {
      continue
    }
  }
  return fallback
}

// ---------------------------------------------------------------------------
// Technology detection rules
// ---------------------------------------------------------------------------

type TechCategory = 'cdn_waf' | 'hosting_platform' | 'cms_framework' | 'analytics_marketing'

type HeaderRule = { name: string; contains?: string; equals?: string }
type HtmlRule = { pattern: RegExp; label: string }

type TechRule = {
  name: string
  category: TechCategory
  headers?: HeaderRule[]
  cookies?: string[]
  cnameSuffixes?: string[]
  htmlPatterns?: HtmlRule[]
  metaGenerator?: string[]
}

const TECH_RULES: readonly TechRule[] = [
  // CDN / WAF
  {
    name: 'Cloudflare',
    category: 'cdn_waf',
    headers: [
      { name: 'cf-ray' },
      { name: 'cf-cache-status' },
      { name: 'cf-mitigated' },
      { name: 'server', contains: 'cloudflare' },
    ],
    cookies: ['__cf_bm', 'cf_clearance', '__cflb', '_cfuvid'],
    cnameSuffixes: ['cdn.cloudflare.net'],
  },
  {
    name: 'CloudFront',
    category: 'cdn_waf',
    headers: [
      { name: 'x-amz-cf-id' },
      { name: 'x-amz-cf-pop' },
      { name: 'via', contains: 'cloudfront' },
      { name: 'x-cache', contains: 'cloudfront' },
      { name: 'server', contains: 'cloudfront' },
    ],
    cnameSuffixes: ['cloudfront.net'],
  },
  {
    name: 'Fastly',
    category: 'cdn_waf',
    headers: [
      { name: 'x-fastly-request-id' },
      { name: 'fastly-debug-digest' },
      { name: 'x-cache', contains: 'fastly' },
      { name: 'via', contains: 'fastly' },
    ],
    cnameSuffixes: ['fastly.net', 'fastlylb.net', 'global.ssl.fastly.net'],
  },
  {
    name: 'Akamai',
    category: 'cdn_waf',
    headers: [
      { name: 'x-akamai-transformed' },
      { name: 'akamai-grn' },
      { name: 'x-akamai-request-id' },
      { name: 'x-akamai-session-info' },
      { name: 'server', contains: 'akamaighost' },
      { name: 'server', contains: 'akamai' },
    ],
    cnameSuffixes: ['akamaiedge.net', 'akamai.net', 'edgekey.net', 'edgesuite.net', 'akamaized.net'],
  },

  // Hosting / Platform
  {
    name: 'Vercel',
    category: 'hosting_platform',
    headers: [
      { name: 'x-vercel-id' },
      { name: 'x-vercel-cache' },
      { name: 'server', contains: 'vercel' },
    ],
    cnameSuffixes: ['vercel-dns.com', 'vercel.app', 'now.sh'],
  },
  {
    name: 'Netlify',
    category: 'hosting_platform',
    headers: [{ name: 'x-nf-request-id' }, { name: 'server', contains: 'netlify' }],
    cnameSuffixes: ['netlify.app', 'netlify.com', 'netlifyglobalcdn.com'],
  },
  {
    name: 'Shopify',
    category: 'hosting_platform',
    headers: [
      { name: 'x-shopid' },
      { name: 'x-shardid' },
      { name: 'x-shopify-stage' },
      { name: 'x-sorting-hat-shopid' },
    ],
    cookies: ['_shopify_s', '_shopify_y', '_shopify_sa_t', 'cart_sig', 'shopify_pay'],
    cnameSuffixes: ['myshopify.com', 'shopify.com'],
    htmlPatterns: [
      { pattern: /cdn\.shopify\.com/i, label: 'cdn.shopify.com' },
      { pattern: /shopify\.theme/i, label: 'Shopify.theme' },
      { pattern: /shopify-section/i, label: 'shopify-section' },
      { pattern: /window\.shopify/i, label: 'window.Shopify' },
      { pattern: /myshopify\.com/i, label: 'myshopify.com' },
    ],
  },
  {
    name: 'AWS',
    category: 'hosting_platform',
    headers: [
      { name: 'x-amz-request-id' },
      { name: 'x-amz-id-2' },
      { name: 'x-amz-server-side-encryption' },
      { name: 'server', contains: 'amazons3' },
      { name: 'server', contains: 'awselb' },
    ],
    cnameSuffixes: ['amazonaws.com', 'elasticbeanstalk.com'],
    htmlPatterns: [
      { pattern: /s3\.amazonaws\.com/i, label: 's3.amazonaws.com' },
      { pattern: /elasticbeanstalk\.com/i, label: 'elasticbeanstalk.com' },
    ],
  },
  {
    name: 'Render',
    category: 'hosting_platform',
    headers: [
      { name: 'rndr-id' },
      { name: 'x-render-origin-server' },
      { name: 'server', contains: 'render' },
    ],
    cnameSuffixes: ['onrender.com'],
  },

  // CMS / Framework
  {
    name: 'WordPress',
    category: 'cms_framework',
    headers: [
      { name: 'link', contains: 'api.w.org' },
      { name: 'x-powered-by', contains: 'wordpress' },
    ],
    htmlPatterns: [
      { pattern: /\/wp-content\//i, label: '/wp-content/' },
      { pattern: /\/wp-includes\//i, label: '/wp-includes/' },
      { pattern: /wp-json/i, label: 'wp-json' },
    ],
    metaGenerator: ['wordpress'],
  },
  {
    name: 'Webflow',
    category: 'cms_framework',
    htmlPatterns: [
      { pattern: /data-wf-page/i, label: 'data-wf-page' },
      { pattern: /data-wf-site/i, label: 'data-wf-site' },
      { pattern: /website-files\.com/i, label: 'website-files.com' },
      { pattern: /webflow\.js/i, label: 'webflow.js' },
    ],
    metaGenerator: ['webflow'],
  },
  {
    name: 'Next.js',
    category: 'cms_framework',
    headers: [
      { name: 'x-powered-by', contains: 'next.js' },
      { name: 'x-nextjs-cache' },
      { name: 'x-nextjs-prerender' },
      { name: 'x-nextjs-stale-time' },
    ],
    htmlPatterns: [
      { pattern: /\/_next\/static\//i, label: '/_next/static/' },
      { pattern: /__NEXT_DATA__/i, label: '__NEXT_DATA__' },
      { pattern: /id="__next"/i, label: 'id="__next"' },
    ],
  },
  {
    name: 'Astro',
    category: 'cms_framework',
    htmlPatterns: [
      { pattern: /data-astro-cid/i, label: 'data-astro-cid' },
      { pattern: /<astro-island/i, label: '<astro-island' },
      { pattern: /astro-slot/i, label: 'astro-slot' },
    ],
    metaGenerator: ['astro'],
  },
  {
    name: 'Ghost',
    category: 'cms_framework',
    htmlPatterns: [
      { pattern: /ghost\.io/i, label: 'ghost.io' },
      { pattern: /data-ghost-search/i, label: 'data-ghost-search' },
      { pattern: /ghost-url/i, label: 'ghost-url' },
    ],
    metaGenerator: ['ghost'],
  },

  // Analytics / Marketing
  {
    name: 'GA4',
    category: 'analytics_marketing',
    htmlPatterns: [
      { pattern: /googletagmanager\.com\/gtag\/js/i, label: 'gtag.js' },
      { pattern: /gtag\s*\(\s*['"]config['"]/i, label: "gtag('config')" },
      { pattern: /google-analytics\.com\/g\/collect/i, label: 'GA4 collect' },
    ],
  },
  {
    name: 'Plausible',
    category: 'analytics_marketing',
    htmlPatterns: [{ pattern: /plausible\.io\/js\//i, label: 'plausible.io/js' }],
  },
  {
    name: 'PostHog',
    category: 'analytics_marketing',
    cookies: ['*_posthog'],
    htmlPatterns: [
      { pattern: /posthog\.com/i, label: 'posthog.com' },
      { pattern: /posthog\.init/i, label: 'posthog.init' },
    ],
  },
  {
    name: 'Meta Pixel',
    category: 'analytics_marketing',
    cookies: ['_fbp', '_fbc'],
    htmlPatterns: [
      { pattern: /connect\.facebook\.net\/en_us\/fbevents\.js/i, label: 'fbevents.js' },
      { pattern: /fbevents\.js/i, label: 'fbevents.js' },
      { pattern: /fbq\s*\(\s*['"]init['"]/i, label: "fbq('init')" },
      { pattern: /facebook\.com\/tr/i, label: 'facebook.com/tr' },
    ],
  },
  {
    name: 'Intercom',
    category: 'analytics_marketing',
    cookies: ['intercom-*', 'intercom_ses*'],
    htmlPatterns: [
      { pattern: /widget\.intercom\.io/i, label: 'widget.intercom.io' },
      { pattern: /intercomcdn\.com/i, label: 'intercomcdn.com' },
      { pattern: /intercomSettings/i, label: 'intercomSettings' },
      { pattern: /window\.intercom/i, label: 'window.intercom' },
    ],
  },
  {
    name: 'Stripe',
    category: 'analytics_marketing',
    cookies: ['__stripe_mid', '__stripe_sid', '__stripe_*'],
    htmlPatterns: [
      { pattern: /js\.stripe\.com/i, label: 'js.stripe.com' },
      { pattern: /stripe\.com\/v3/i, label: 'stripe.com/v3' },
    ],
  },
]

function matchWildcard(value: string, pattern: string): boolean {
  if (!pattern.includes('*')) return value === pattern
  const escaped = pattern.split('*').map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
  return new RegExp(`^${escaped.join('.*')}$`).test(value)
}

type DetectionInput = {
  headerEntries: Array<{ headers: Record<string, string>; cookies: string[] }>
  cnameChain: string[]
  html: string
  metaGenerator: string | null
}

function detectTechnologies(input: DetectionInput): {
  technologies: Record<TechCategory, string[]>
  evidence: Record<string, string[]>
} {
  const technologies: Record<TechCategory, string[]> = {
    cdn_waf: [],
    hosting_platform: [],
    cms_framework: [],
    analytics_marketing: [],
  }
  const evidence: Record<string, string[]> = {}

  const allCookieNames = uniqueStrings(
    input.headerEntries.flatMap((entry) =>
      entry.cookies.map((cookie) => cookie.split('=')[0]?.trim().toLowerCase() ?? '').filter(Boolean),
    ),
  )

  for (const rule of TECH_RULES) {
    const hits = new Set<string>()

    for (const headerRule of rule.headers ?? []) {
      const headerName = headerRule.name.toLowerCase()
      for (const entry of input.headerEntries) {
        const value = entry.headers[headerName]
        if (value === undefined) continue
        const lowerValue = value.toLowerCase()
        if (headerRule.equals !== undefined && lowerValue !== headerRule.equals.toLowerCase()) continue
        if (headerRule.contains !== undefined && !lowerValue.includes(headerRule.contains.toLowerCase())) continue
        hits.add(`header: ${headerName}`)
        break
      }
    }

    for (const pattern of rule.cookies ?? []) {
      const matched = allCookieNames.find((name) => matchWildcard(name, pattern.toLowerCase()))
      if (matched) hits.add(`cookie: ${matched}`)
    }

    for (const suffix of rule.cnameSuffixes ?? []) {
      const matchedHost = input.cnameChain.find((host) => hostMatchesSuffix(host, suffix))
      if (matchedHost) hits.add(`cname: ${matchedHost}`)
    }

    if (input.html) {
      for (const htmlRule of rule.htmlPatterns ?? []) {
        if (htmlRule.pattern.test(input.html)) {
          hits.add(`html: ${htmlRule.label}`)
        }
      }
    }

    if (input.metaGenerator) {
      const generator = input.metaGenerator.toLowerCase()
      if ((rule.metaGenerator ?? []).some((g) => generator.includes(g))) {
        hits.add(`meta generator: ${truncate(input.metaGenerator, 60)}`)
      }
    }

    if (hits.size > 0) {
      technologies[rule.category].push(rule.name)
      evidence[rule.name] = [...hits].slice(0, 8)
    }
  }

  return { technologies, evidence }
}

// ---------------------------------------------------------------------------
// HSTS
// ---------------------------------------------------------------------------

function parseHsts(finalHeaders: Record<string, string> | undefined, isHttps: boolean): {
  hsts: boolean
  max_age: number | null
  include_subdomains: boolean
  preload: boolean
} {
  const raw = isHttps ? finalHeaders?.['strict-transport-security'] : undefined
  if (!raw) {
    return { hsts: false, max_age: null, include_subdomains: false, preload: false }
  }
  const maxAgeMatch = /max-age\s*=\s*(\d+)/i.exec(raw)
  return {
    hsts: true,
    max_age: maxAgeMatch ? Number(maxAgeMatch[1]) : null,
    include_subdomains: /includesubdomains/i.test(raw),
    preload: /preload/i.test(raw),
  }
}

// ---------------------------------------------------------------------------
// Main entry
// ---------------------------------------------------------------------------

export type TechStackResult = {
  domain: string
  http_status: number
  final_url: string
  redirect_chain: string[]
  title: string | null
  favicon: string
  meta_generator: string | null
  content_type: string | null
  html_truncated: boolean
  cname_chain: string[]
  ssl: {
    https_reachable: boolean
    final_protocol: 'http' | 'https'
    hsts: boolean
    hsts_max_age: number | null
    hsts_include_subdomains: boolean
    hsts_preload: boolean
    certificate: CertificateInfo | null
  }
  technologies: Record<TechCategory, string[]>
  evidence: Record<string, string[]>
}

export async function getTechStack(domain: string): Promise<TechStackResult> {
  const deadline = Date.now() + FETCH_BUDGET_MS

  const cnamePromise = Promise.all([
    getCnameChain(domain, 1000),
    getCnameChain(`www.${domain}`, 1000),
  ]).then((chains) => uniqueStrings(chains.flat()))

  const certPromise = fetchCertificateInfo(domain)
  const site = await fetchSite(domain, deadline)

  const [cnameChain, certificate] = await Promise.all([cnamePromise, certPromise])

  const headerEntries = site.snapshots.map((snapshot) => {
    const headers: Record<string, string> = {}
    for (const [key, value] of snapshot.headers) {
      headers[key] = headers[key] ? `${headers[key]}, ${value}` : value
    }
    return { headers, cookies: snapshot.cookies }
  })

  const finalHeaders = headerEntries[headerEntries.length - 1]?.headers
  const isHttps = site.protocol === 'https'
  const hsts = parseHsts(finalHeaders, isHttps)

  const title = extractTitle(site.html)
  const metaGenerator = extractMetaGenerator(site.html)
  const favicon = extractFavicon(site.html, site.finalUrl)

  const { technologies, evidence } = detectTechnologies({
    headerEntries,
    cnameChain,
    html: site.html,
    metaGenerator,
  })

  return {
    domain,
    http_status: site.status,
    final_url: site.finalUrl,
    redirect_chain: site.visitedUrls,
    title,
    favicon,
    meta_generator: metaGenerator,
    content_type: finalHeaders?.['content-type'] ?? null,
    html_truncated: site.htmlTruncated,
    cname_chain: cnameChain,
    ssl: {
      https_reachable: isHttps,
      final_protocol: site.protocol,
      hsts: hsts.hsts,
      hsts_max_age: hsts.max_age,
      hsts_include_subdomains: hsts.include_subdomains,
      hsts_preload: hsts.preload,
      certificate,
    },
    technologies,
    evidence,
  }
}
