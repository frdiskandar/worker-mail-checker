import { AppError } from './errors'
import { DNS_TYPE, getMxRecords, getTxtRecords, queryDns, decodeTxtData, type DnsRecord, type MxRecord } from './dns'
import { hostMatchesAnySuffix, normalizeHost, truncate, uniqueStrings } from './domain-utils'
import {
  COMMON_DKIM_SELECTORS,
  DISPOSABLE_EMAIL_DOMAINS,
  EMAIL_FORWARDER_MX_SUFFIXES,
  FREE_EMAIL_DOMAINS,
  PROVIDER_RULES,
} from './providers-data'
import { getRdapLastChangedAt } from './rdap'

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export type ProviderDetection = {
  name: string
  confidence: 'high' | 'medium' | 'low'
  score: number
  evidence: string[]
}

export type SpfInfo = {
  present: boolean
  raw: string | null
  valid: boolean
  policy: string | null
  includes: string[]
  redirect: string | null
  lookup_count: number
  include_chain: Array<{
    domain: string
    status: 'ok' | 'no_spf' | 'error'
    policy: string | null
    includes: string[]
  }>
  issues: string[]
}

export type DmarcInfo = {
  present: boolean
  raw: string | null
  valid: boolean
  policy: string | null
  subdomain_policy: string | null
  pct: number | null
  rua: string[]
  ruf: string[]
  issues: string[]
}

export type DkimSelectorFound = {
  selector: string
  record: string | null
  key_present: boolean
  cname_targets: string[]
}

export type DkimInfo = {
  found: boolean
  selectors_checked: string[]
  selectors_found: DkimSelectorFound[]
  wildcard_filtered_selectors: string[]
}

export type EmailIntelResult = {
  domain: string
  wildcard_dns: boolean
  is_free_provider: boolean
  is_disposable: boolean
  email_forwarder: boolean
  risk: number
  has_valid_mx: boolean
  is_deliverable_ready: boolean
  deliverability_score: number
  deliverability_issues: string[]
  mx_host: string | null
  mx_ip: string | null
  mx_info: string | null
  last_changed_at: string | null
  provider: {
    primary: string | null
    confidence: 'high' | 'medium' | 'low' | null
    detected: ProviderDetection[]
  }
  mx: {
    records: MxRecord[]
    null_mx: boolean
  }
  spf: SpfInfo
  dmarc: DmarcInfo
  dkim: DkimInfo
  txt_records: string[]
}

// ---------------------------------------------------------------------------
// SPF parsing
// ---------------------------------------------------------------------------

type ParsedSpf = {
  includes: string[]
  redirect: string | null
  policy: string | null
  lookupCount: number
  hasAll: boolean
}

const ALL_TOKEN_RE = /^([+\-~?]?)all$/i
const SPF_LOOKUP_RE = /^(?:include:|a(?::|\/|$)|mx(?::|\/|$)|ptr(?::|$)|exists:|redirect=)/i

function stripQualifier(token: string): string {
  if (/^[+\-~?]/.test(token)) return token.slice(1)
  return token
}

function parseSpfRecord(record: string): ParsedSpf {
  const tokens = record.trim().split(/\s+/).slice(1)
  const includes: string[] = []
  let redirect: string | null = null
  let policy: string | null = null
  let lookupCount = 0

  for (const token of tokens) {
    const allMatch = ALL_TOKEN_RE.exec(token)
    if (allMatch) {
      const qualifier = allMatch[1] || '+'
      policy = `${qualifier}all`
      continue
    }

    const bare = stripQualifier(token)
    if (/^include:/i.test(bare)) {
      const value = normalizeHost(bare.slice('include:'.length))
      if (value) includes.push(value)
      lookupCount++
      continue
    }
    if (/^redirect=/i.test(bare)) {
      const value = normalizeHost(bare.slice('redirect='.length))
      if (value) redirect = value
      lookupCount++
      continue
    }
    if (SPF_LOOKUP_RE.test(bare)) {
      lookupCount++
    }
  }

  return {
    includes: uniqueStrings(includes),
    redirect,
    policy,
    lookupCount,
    hasAll: policy !== null,
  }
}

type IncludeChainEntry = SpfInfo['include_chain'][number]

async function resolveSpfIncludeChain(
  parsed: ParsedSpf,
  rootLookupCount: number,
): Promise<{
  chain: IncludeChainEntry[]
  allIncludeDomains: string[]
  totalLookupCount: number
  truncated: boolean
}> {
  const queue: string[] = [...parsed.includes]
  if (parsed.redirect) queue.push(parsed.redirect)

  const visited = new Set<string>()
  const chain: IncludeChainEntry[] = []
  const allIncludeDomains: string[] = [...parsed.includes]
  if (parsed.redirect) allIncludeDomains.push(parsed.redirect)

  let totalLookupCount = rootLookupCount
  let fetched = 0
  const MAX_FETCHES = 6
  let truncated = false

  while (queue.length > 0) {
    if (fetched >= MAX_FETCHES) {
      truncated = true
      break
    }
    const current = queue.shift()!
    if (!current || visited.has(current)) continue
    visited.add(current)
    fetched++

    try {
      const txtRecords = await getTxtRecords(current, 2500)
      const spf = txtRecords.find((r) => /^v=spf1(?:\s|$)/i.test(r))
      if (!spf) {
        chain.push({ domain: current, status: 'no_spf', policy: null, includes: [] })
        continue
      }
      const nested = parseSpfRecord(spf)
      totalLookupCount += nested.lookupCount
      allIncludeDomains.push(...nested.includes)
      if (nested.redirect) allIncludeDomains.push(nested.redirect)
      chain.push({
        domain: current,
        status: 'ok',
        policy: nested.policy,
        includes: nested.includes,
      })
      for (const next of [...nested.includes, ...(nested.redirect ? [nested.redirect] : [])]) {
        if (!visited.has(next)) queue.push(next)
      }
    } catch {
      chain.push({ domain: current, status: 'error', policy: null, includes: [] })
    }
  }

  return {
    chain,
    allIncludeDomains: uniqueStrings(allIncludeDomains),
    totalLookupCount,
    truncated,
  }
}

// ---------------------------------------------------------------------------
// DMARC parsing
// ---------------------------------------------------------------------------

const DMARC_POLICIES = new Set(['reject', 'quarantine', 'none'])

function parseDmarc(txtRecords: string[]): DmarcInfo {
  const issues: string[] = []
  const dmarcRecords = txtRecords.filter((r) => /^v=dmarc1(?:\s*;|\s*$)/i.test(r))

  if (dmarcRecords.length === 0) {
    return {
      present: false,
      raw: null,
      valid: false,
      policy: null,
      subdomain_policy: null,
      pct: null,
      rua: [],
      ruf: [],
      issues: ['DMARC record not found at _dmarc.<domain>'],
    }
  }
  if (dmarcRecords.length > 1) {
    issues.push('Multiple DMARC records found; using the first one')
  }

  const raw = dmarcRecords[0]!
  const tags = new Map<string, string>()
  for (const part of raw.split(';')) {
    const trimmed = part.trim()
    if (!trimmed) continue
    const eq = trimmed.indexOf('=')
    if (eq === -1) continue
    const key = trimmed.slice(0, eq).trim().toLowerCase()
    const value = trimmed.slice(eq + 1).trim()
    if (key && !tags.has(key)) tags.set(key, value)
  }

  const version = tags.get('v')?.toUpperCase() ?? null
  const policyRaw = tags.get('p')?.toLowerCase() ?? null
  const policy = policyRaw && DMARC_POLICIES.has(policyRaw) ? policyRaw : null
  const spRaw = tags.get('sp')?.toLowerCase() ?? null
  const subdomainPolicy = spRaw && DMARC_POLICIES.has(spRaw) ? spRaw : null

  if (version !== 'DMARC1') issues.push('DMARC record version tag (v=DMARC1) is invalid')
  if (!policy) issues.push('DMARC record has a missing or invalid p= policy')

  let pct: number | null = null
  const pctRaw = tags.get('pct')
  if (pctRaw !== undefined) {
    const n = Number(pctRaw)
    if (Number.isInteger(n) && n >= 0 && n <= 100) {
      pct = n
    } else {
      issues.push('DMARC pct= value is invalid')
    }
  }

  const splitList = (value: string | undefined): string[] =>
    value
      ? value
          .split(',')
          .map((v) => v.trim())
          .filter(Boolean)
      : []

  const valid = version === 'DMARC1' && policy !== null

  return {
    present: true,
    raw,
    valid,
    policy,
    subdomain_policy: subdomainPolicy,
    pct,
    rua: splitList(tags.get('rua')),
    ruf: splitList(tags.get('ruf')),
    issues,
  }
}

// ---------------------------------------------------------------------------
// DKIM checking (+ wildcard DNS filtering)
// ---------------------------------------------------------------------------

function extractDkimKeyP(record: string): string | null {
  const match = /(?:^|;)\s*p\s*=\s*([^;\s]+)/i.exec(record)
  if (!match) return null
  const value = match[1]!.trim()
  if (!value) return null
  return value
}

function isDkimKeyRecord(record: string): boolean {
  // Must hold an actual public key (p=...), not just a wildcard/SPF TXT record.
  const looksLikeDkim = /(?:^|;)\s*(?:v\s*=\s*dkim1|k\s*=\s*[a-z0-9-]+|p\s*=)/i.test(record)
  return looksLikeDkim && extractDkimKeyP(record) !== null
}

type RawDkimProbe = {
  selector: string
  txtValues: string[]
  cnameTargets: string[]
}

async function probeDkimSelector(domain: string, selector: string): Promise<RawDkimProbe> {
  const name = `${selector}._domainkey.${domain}`
  const records = await queryDns(name, 'TXT', 2500)
  const txtValues = records
    .filter((r) => r.type === DNS_TYPE.TXT)
    .map((r) => decodeTxtData(r.data).trim())
    .filter(Boolean)
  const cnameTargets = records
    .filter((r) => r.type === DNS_TYPE.CNAME)
    .map((r) => normalizeHost(r.data))
    .filter(Boolean)
  return { selector, txtValues, cnameTargets }
}

type WildcardProbe = {
  detected: boolean
  txtValues: string[]
  cnameTargets: string[]
}

async function detectWildcardDns(domain: string, randomLabel: string): Promise<WildcardProbe> {
  const selectorName = `${randomLabel}._domainkey.${domain}`
  const subName = `${randomLabel}.${domain}`

  const [selectorTxtRes, subTxtRes, subARes] = await Promise.allSettled([
    queryDns(selectorName, 'TXT', 2500),
    queryDns(subName, 'TXT', 2500),
    queryDns(subName, 'A', 2500),
  ])

  const txtValues: string[] = []
  const cnameTargets: string[] = []
  let detected = false

  const inspectRecords = (records: DnsRecord[] | undefined) => {
    if (!records || records.length === 0) return
    detected = true
    for (const record of records) {
      if (record.type === DNS_TYPE.TXT) {
        const decoded = decodeTxtData(record.data).trim()
        if (decoded) txtValues.push(decoded)
      } else if (record.type === DNS_TYPE.CNAME) {
        const target = normalizeHost(record.data)
        if (target) cnameTargets.push(target)
      }
    }
  }

  if (selectorTxtRes.status === 'fulfilled') inspectRecords(selectorTxtRes.value)
  if (subTxtRes.status === 'fulfilled') inspectRecords(subTxtRes.value)
  if (subARes.status === 'fulfilled') inspectRecords(subARes.value)

  return { detected, txtValues: uniqueStrings(txtValues), cnameTargets: uniqueStrings(cnameTargets) }
}

type DkimEvaluation = {
  dkim: DkimInfo
  foundSelectorsWithCnames: DkimSelectorFound[]
}

async function evaluateDkim(
  domain: string,
  extraSelectors: readonly string[],
  randomLabel: string,
): Promise<{ dkim: DkimInfo; wildcard_dns: boolean; foundSelectors: DkimSelectorFound[] }> {
  const selectors = uniqueStrings(
    [...COMMON_DKIM_SELECTORS, ...extraSelectors].map((s) => s.toLowerCase()).filter(Boolean),
  )

  const wildcard = await detectWildcardDns(domain, randomLabel)
  const wildcardTxtSet = new Set(wildcard.txtValues)
  const wildcardCnameSet = new Set(wildcard.cnameTargets)

  const probeResults = await Promise.allSettled(selectors.map((selector) => probeDkimSelector(domain, selector)))

  const wildcardFiltered: string[] = []
  const candidates: Array<{
    selector: string
    record: string | null
    keyP: string | null
    cnameTargets: string[]
    wasWildcardMatch: boolean
  }> = []

  probeResults.forEach((result, index) => {
    const selector = selectors[index]!
    if (result.status !== 'fulfilled') {
      candidates.push({
        selector,
        record: null,
        keyP: null,
        cnameTargets: [],
        wasWildcardMatch: false,
      })
      return
    }

    const probe = result.value
    const keyRecord = probe.txtValues.find(isDkimKeyRecord) ?? null
    const keyP = keyRecord ? extractDkimKeyP(keyRecord) : null

    let wildcardMatch = false
    if (keyRecord && wildcardTxtSet.has(keyRecord)) wildcardMatch = true
    if (wildcard.detected && probe.txtValues.some((v) => wildcardTxtSet.has(v))) wildcardMatch = true
    if (probe.cnameTargets.some((t) => wildcardCnameSet.has(t))) wildcardMatch = true

    const hasGenuineCname = probe.cnameTargets.length > 0 && !wildcardMatch

    if (
      wildcardMatch ||
      (!keyRecord && !hasGenuineCname && probe.txtValues.length > 0 && wildcard.detected)
    ) {
      wildcardFiltered.push(selector)
      candidates.push({
        selector,
        record: null,
        keyP: null,
        cnameTargets: [],
        wasWildcardMatch: true,
      })
      return
    }

    candidates.push({
      selector,
      record: keyRecord,
      keyP,
      cnameTargets: hasGenuineCname ? probe.cnameTargets : [],
      wasWildcardMatch: false,
    })
  })

  // A real DKIM key must not be reused across multiple selectors of the same
  // domain — that pattern indicates a wildcard TXT record returning the same
  // value for every name.
  const keyPCounts = new Map<string, number>()
  for (const c of candidates) {
    if (c.keyP) keyPCounts.set(c.keyP, (keyPCounts.get(c.keyP) ?? 0) + 1)
  }

  const selectorsFound: DkimSelectorFound[] = []
  for (const c of candidates) {
    if (c.wasWildcardMatch) continue
    const duplicateKey = c.keyP !== null && (keyPCounts.get(c.keyP) ?? 0) > 1
    if (duplicateKey) {
      wildcardFiltered.push(c.selector)
      continue
    }
    if (c.record || c.cnameTargets.length > 0) {
      selectorsFound.push({
        selector: c.selector,
        record: c.record ? truncate(c.record, 1000) : null,
        key_present: c.keyP !== null,
        cname_targets: c.cnameTargets,
      })
    }
  }

  const dkim: DkimInfo = {
    found: selectorsFound.length > 0,
    selectors_checked: selectors,
    selectors_found: selectorsFound,
    wildcard_filtered_selectors: uniqueStrings(wildcardFiltered),
  }

  return { dkim, wildcard_dns: wildcard.detected, foundSelectors: selectorsFound }
}

// ---------------------------------------------------------------------------
// Provider detection
// ---------------------------------------------------------------------------

function scoreToConfidence(score: number): 'high' | 'medium' | 'low' {
  if (score >= 50) return 'high'
  if (score >= 25) return 'medium'
  return 'low'
}

function detectProviders(params: {
  mxHosts: string[]
  spfIncludeDomains: string[]
  txtRecords: string[]
  foundSelectors: DkimSelectorFound[]
}): { primary: string | null; confidence: 'high' | 'medium' | 'low' | null; detected: ProviderDetection[] } {
  const { mxHosts, spfIncludeDomains, txtRecords, foundSelectors } = params
  const detected: ProviderDetection[] = []

  for (const rule of PROVIDER_RULES) {
    const evidence: string[] = []
    let score = 0

    const mxHits = mxHosts.filter((host) => hostMatchesAnySuffix(host, rule.mxSuffixes ?? []))
    if (mxHits.length > 0) {
      score += 50
      for (const host of uniqueStrings(mxHits).slice(0, 3)) evidence.push(`mx: ${host}`)
    }

    const spfHits = spfIncludeDomains.filter((d) => hostMatchesAnySuffix(d, rule.spfIncludeSuffixes ?? []))
    if (spfHits.length > 0) {
      score += 25
      for (const d of uniqueStrings(spfHits).slice(0, 3)) evidence.push(`spf include: ${d}`)
    }

    const matchingTxt = txtRecords.filter((t) => (rule.txtPatterns ?? []).some((re) => re.test(t)))
    if (matchingTxt.length > 0) {
      score += 20
      evidence.push(`txt verification: ${truncate(matchingTxt[0]!, 80)}`)
    }

    const selectorRuleHits = foundSelectors.filter(
      (s) => (rule.dkimSelectors ?? []).some((sel) => sel.toLowerCase() === s.selector.toLowerCase()),
    )
    if (selectorRuleHits.length > 0) {
      score += 30
      for (const hit of selectorRuleHits.slice(0, 3)) evidence.push(`dkim selector: ${hit.selector}`)
    }

    const cnameRuleHits: string[] = []
    for (const sel of foundSelectors) {
      for (const target of sel.cname_targets) {
        if (hostMatchesAnySuffix(target, rule.dkimCnameSuffixes ?? [])) {
          cnameRuleHits.push(`${sel.selector} -> ${target}`)
        }
      }
    }
    if (cnameRuleHits.length > 0) {
      score += 35
      for (const hit of uniqueStrings(cnameRuleHits).slice(0, 3)) evidence.push(`dkim cname: ${hit}`)
    }

    if (evidence.length > 0) {
      detected.push({
        name: rule.name,
        confidence: scoreToConfidence(score),
        score,
        evidence,
      })
    }
  }

  // Resend sends through Amazon SES. When a genuine Resend DKIM key exists,
  // do not also report the generic amazonaws/amazonses records as SES.
  const hasResend = detected.some((d) => d.name === 'Resend')
  const filtered = hasResend ? detected.filter((d) => d.name !== 'Amazon SES') : detected

  filtered.sort((a, b) => b.score - a.score || a.name.localeCompare(b.name))

  return {
    primary: filtered[0]?.name ?? null,
    confidence: filtered[0]?.confidence ?? null,
    detected: filtered,
  }
}

// ---------------------------------------------------------------------------
// Main entry
// ---------------------------------------------------------------------------

export type EmailIntelOptions = {
  dkimSelectors?: readonly string[]
}

export async function getEmailIntel(domain: string, options: EmailIntelOptions = {}): Promise<EmailIntelResult> {
  const randomLabel = `zx${crypto.randomUUID().replace(/-/g, '').slice(0, 10)}`

  // Phase 1: base DNS records + wildcard probe + RDAP last-changed in parallel.
  const baseResults = await Promise.allSettled([
    getMxRecords(domain, 3000),
    getTxtRecords(domain, 3000),
    getTxtRecords(`_dmarc.${domain}`, 3000),
    detectWildcardDns(domain, randomLabel),
    getRdapLastChangedAt(domain),
  ])

  const requireFulfilled = <T>(result: PromiseSettledResult<T>, context: string): T => {
    if (result.status === 'rejected') {
      const reason: unknown = result.reason
      if (reason instanceof AppError) throw reason
      throw new AppError(502, 'DNS_UPSTREAM_ERROR', `Failed to resolve ${context}`)
    }
    return result.value
  }

  const mxRecordsRaw = requireFulfilled(baseResults[0]!, `MX records for ${domain}`)
  const txtRecords = requireFulfilled(baseResults[1]!, `TXT records for ${domain}`)
  const dmarcTxt = requireFulfilled(baseResults[2]!, `DMARC record for ${domain}`)
  const wildcardProbe: WildcardProbe =
    baseResults[3]!.status === 'fulfilled'
      ? baseResults[3]!.value
      : { detected: false, txtValues: [], cnameTargets: [] }
  const lastChangedAt: string | null =
    baseResults[4]!.status === 'fulfilled' ? baseResults[4]!.value : null

  const nullMx = mxRecordsRaw.some((r) => r.host === '.' || r.host === '')
  const validMx = mxRecordsRaw.filter((r) => r.host !== '.' && r.host !== '')
  const mxHosts = validMx.map((r) => r.host)
  const hasValidMx = validMx.length > 0

  const primaryMx = validMx[0] ?? null
  const mxHost = primaryMx?.host ?? null
  const mxInfo = primaryMx
    ? `Using MX pointer ${primaryMx.host} from DNS with priority: ${primaryMx.priority}`
    : null
  const emailForwarder = mxHosts.some((host) => hostMatchesAnySuffix(host, EMAIL_FORWARDER_MX_SUFFIXES))

  // Phase 2: SPF evaluation (with include chain) + DKIM evaluation in parallel.
  const spfRecords = txtRecords.filter((r) => /^v=spf1(?:\s|$)/i.test(r))
  const dmarc = parseDmarc(dmarcTxt)

  const spfPromise = (async (): Promise<{ spf: SpfInfo; includeDomains: string[] }> => {
    if (spfRecords.length === 0) {
      return {
        spf: {
          present: false,
          raw: null,
          valid: false,
          policy: null,
          includes: [],
          redirect: null,
          lookup_count: 0,
          include_chain: [],
          issues: ['SPF record not found'],
        },
        includeDomains: [],
      }
    }

    const issues: string[] = []
    if (spfRecords.length > 1) {
      issues.push('Multiple SPF records found; SPF must be a single record')
    }

    const raw = spfRecords[0]!
    const parsed = parseSpfRecord(raw)
    const { chain, allIncludeDomains, totalLookupCount, truncated } = await resolveSpfIncludeChain(
      parsed,
      parsed.lookupCount,
    )

    if (totalLookupCount > 10) {
      issues.push(`SPF DNS lookup limit exceeded (${totalLookupCount} > 10)`)
    } else if (truncated) {
      issues.push('SPF include chain truncated during analysis')
    }
    if (!parsed.hasAll) {
      issues.push("SPF record has no 'all' mechanism (defaults to neutral)")
    }
    if (parsed.policy === '+all') {
      issues.push('SPF uses +all, allowing any server to send mail as this domain')
    }
    if (parsed.redirect && parsed.hasAll) {
      issues.push("SPF record contains both an 'all' mechanism and redirect= modifier")
    }

    const valid = spfRecords.length === 1 && totalLookupCount <= 10

    const spf: SpfInfo = {
      present: true,
      raw,
      valid,
      policy: parsed.policy,
      includes: parsed.includes,
      redirect: parsed.redirect,
      lookup_count: totalLookupCount,
      include_chain: chain,
      issues,
    }
    return { spf, includeDomains: allIncludeDomains }
  })()

  const dkimPromise = evaluateDkim(domain, options.dkimSelectors ?? [], randomLabel)

  // Resolve the primary MX host to its first IPv4 (fallback IPv6) address.
  // Best-effort: failures leave mx_ip as null.
  const mxIpPromise = (async (): Promise<string | null> => {
    if (!mxHost) return null
    try {
      const aRecords = await queryDns(mxHost, 'A', 2500)
      const ipv4 = aRecords.find((r) => r.type === DNS_TYPE.A)?.data.trim()
      if (ipv4) return ipv4
      const aaaaRecords = await queryDns(mxHost, 'AAAA', 2500)
      return aaaaRecords.find((r) => r.type === DNS_TYPE.AAAA)?.data.trim() ?? null
    } catch {
      return null
    }
  })()

  const [spfOutcome, dkimOutcome, mxIpOutcome] = await Promise.allSettled([
    spfPromise,
    dkimPromise,
    mxIpPromise,
  ])

  let spf: SpfInfo
  let includeDomains: string[]
  if (spfOutcome.status === 'fulfilled') {
    spf = spfOutcome.value.spf
    includeDomains = spfOutcome.value.includeDomains
  } else {
    const reason: unknown = spfOutcome.reason
    if (reason instanceof AppError) throw reason
    throw new AppError(502, 'DNS_UPSTREAM_ERROR', 'Failed to evaluate SPF records')
  }

  let dkim: DkimInfo
  let wildcard_dns = wildcardProbe.detected
  let foundSelectors: DkimSelectorFound[]
  if (dkimOutcome.status === 'fulfilled') {
    dkim = dkimOutcome.value.dkim
    wildcard_dns = wildcard_dns || dkimOutcome.value.wildcard_dns
    foundSelectors = dkimOutcome.value.foundSelectors
  } else {
    const reason: unknown = dkimOutcome.reason
    if (reason instanceof AppError) throw reason
    throw new AppError(502, 'DNS_UPSTREAM_ERROR', 'Failed to evaluate DKIM records')
  }

  // Phase 3: provider detection.
  const spfIncludeDomains = uniqueStrings([
    ...spf.includes,
    ...(spf.redirect ? [spf.redirect] : []),
    ...includeDomains,
    ...spf.include_chain.flatMap((entry) => entry.includes),
  ])

  const provider = detectProviders({
    mxHosts,
    spfIncludeDomains,
    txtRecords,
    foundSelectors,
  })

  // Phase 4: deliverability scoring.
  const deliverabilityIssues: string[] = []
  let deliverabilityScore = 0

  if (hasValidMx) {
    deliverabilityScore += 30
  } else {
    deliverabilityIssues.push(nullMx ? 'Domain publishes a null MX (does not accept email)' : 'No valid MX records found')
  }

  let spfEnforced = false
  if (!spf.present) {
    deliverabilityIssues.push('SPF record not found')
  } else if (!spf.valid) {
    deliverabilityIssues.push('SPF record is invalid')
    for (const issue of spf.issues) {
      if (!deliverabilityIssues.includes(issue)) deliverabilityIssues.push(issue)
    }
  } else {
    switch (spf.policy) {
      case '-all':
        deliverabilityScore += 25
        spfEnforced = true
        break
      case '~all':
        deliverabilityScore += 20
        spfEnforced = true
        break
      case '?all':
        deliverabilityScore += 10
        deliverabilityIssues.push("SPF policy is '?all' (neutral); use ~all or -all")
        break
      case '+all':
        deliverabilityIssues.push("SPF policy is '+all'; this provides no protection")
        break
      default:
        deliverabilityScore += 5
        deliverabilityIssues.push("SPF record has no 'all' mechanism")
        break
    }
  }

  let dmarcEnforced = false
  if (!dmarc.present) {
    deliverabilityIssues.push('DMARC record not found')
  } else if (!dmarc.valid) {
    deliverabilityIssues.push('DMARC record is invalid')
  } else if (dmarc.policy === 'reject') {
    deliverabilityScore += 25
    dmarcEnforced = true
  } else if (dmarc.policy === 'quarantine') {
    deliverabilityScore += 20
    dmarcEnforced = true
  } else {
    deliverabilityScore += 10
    deliverabilityIssues.push("DMARC policy is 'none' (monitoring only, not enforced)")
  }

  if (dkim.found) {
    deliverabilityScore += 20
  } else {
    deliverabilityIssues.push('No DKIM record found on common selectors')
  }

  // DKIM selector names are often random (SES, Postmark, Mailgun), so a missing
  // detectable DKIM record does not block "deliverable ready". It still adds
  // 20 points to the score when detected.
  const isDeliverableReady =
    hasValidMx && spf.present && spf.valid && spfEnforced && dmarc.present && dmarc.valid && dmarcEnforced

  const mxIp = mxIpOutcome.status === 'fulfilled' ? mxIpOutcome.value : null

  const isFreeProvider = FREE_EMAIL_DOMAINS.has(domain)
  const isDisposable = DISPOSABLE_EMAIL_DOMAINS.has(domain)

  // Risk score 0-100: higher means riskier for email sending/trust.
  let risk = 0
  if (isDisposable) risk += 50
  if (isFreeProvider) risk += 10
  if (!hasValidMx || nullMx) risk += 30
  if (emailForwarder) risk += 5
  if (wildcard_dns) risk += 10
  if (!spf.present) risk += 15
  else if (!spf.valid) risk += 15
  else if (spf.policy === '+all') risk += 20
  else if (spf.policy === '?all') risk += 5
  if (!dmarc.present) risk += 15
  else if (!dmarc.valid) risk += 15
  else if (dmarc.policy === 'none') risk += 10
  if (!dkim.found) risk += 5

  return {
    domain,
    wildcard_dns,
    is_free_provider: isFreeProvider,
    is_disposable: isDisposable,
    email_forwarder: emailForwarder,
    risk: Math.max(0, Math.min(100, risk)),
    has_valid_mx: hasValidMx,
    is_deliverable_ready: isDeliverableReady,
    deliverability_score: Math.max(0, Math.min(100, deliverabilityScore)),
    deliverability_issues: uniqueStrings(deliverabilityIssues),
    mx_host: mxHost,
    mx_ip: mxIp,
    mx_info: mxInfo,
    last_changed_at: lastChangedAt,
    provider,
    mx: {
      records: validMx,
      null_mx: nullMx,
    },
    spf,
    dmarc,
    dkim,
    txt_records: txtRecords.slice(0, 30),
  }
}
