import { Hono } from 'hono'
import { AppError, serializeError } from '../lib/errors'
import { getEmailIntel } from '../lib/email-intel'
import { getRdapIntel } from '../lib/rdap'
import { getTechStack } from '../lib/tech-stack'
import {
  domainQuerySchema,
  emailIntelQuerySchema,
  normalizeDomainInput,
  parseStrictQuery,
} from '../lib/validation'
import type { AppEnv } from '../types'

const v1 = new Hono<AppEnv>()

// GET /v1/domain/email-intel?domain=example.com[&dkim_selector=google,resend]
v1.get('/domain/email-intel', async (c) => {
  const query = parseStrictQuery(new URL(c.req.url), emailIntelQuerySchema)
  const { input, domain } = normalizeDomainInput(query.domain)

  const dkimSelectors = query.dkim_selector
    ? query.dkim_selector
        .split(',')
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean)
    : undefined

  const data = await getEmailIntel(domain, { dkimSelectors })
  return c.json({ success: true, data: { input, ...data } })
})

// GET /v1/domain/rdap?domain=example.com
v1.get('/domain/rdap', async (c) => {
  const query = parseStrictQuery(new URL(c.req.url), domainQuerySchema)
  const { input, domain } = normalizeDomainInput(query.domain)

  const data = await getRdapIntel(domain)
  return c.json({ success: true, data: { input, ...data } })
})

// GET /v1/domain/tech-stack?domain=example.com
v1.get('/domain/tech-stack', async (c) => {
  const query = parseStrictQuery(new URL(c.req.url), domainQuerySchema)
  const { input, domain } = normalizeDomainInput(query.domain)

  const data = await getTechStack(domain)
  return c.json({ success: true, data: { input, ...data } })
})

type PartialError = {
  status: number
  code: string
  message: string
  details?: unknown
}

// GET /v1/domain/enrich?domain=example.com
v1.get('/domain/enrich', async (c) => {
  const query = parseStrictQuery(new URL(c.req.url), domainQuerySchema)
  const { input, domain } = normalizeDomainInput(query.domain)

  const [emailResult, rdapResult, techResult] = await Promise.allSettled([
    getEmailIntel(domain),
    getRdapIntel(domain),
    getTechStack(domain),
  ])

  const partialErrors: Record<string, PartialError> = {}

  function settle<T>(key: string, result: PromiseSettledResult<T>): T | null {
    if (result.status === 'fulfilled') return result.value
    const serialized = serializeError(result.reason)
    if (serialized.status >= 500) {
      console.error(`[enrich] ${key} failed:`, result.reason)
    }
    partialErrors[key] = serialized
    return null
  }

  const email_intel = settle('email_intel', emailResult)
  const rdap = settle('rdap', rdapResult)
  const tech_stack = settle('tech_stack', techResult)

  if (email_intel === null && rdap === null && tech_stack === null) {
    const statuses = Object.values(partialErrors).map((e) => e.status)
    const status = statuses.length > 0 && statuses.every((s) => s === 504) ? 504 : 502
    throw new AppError(status, 'ALL_LOOKUPS_FAILED', 'All enrichment lookups failed', partialErrors)
  }

  return c.json({
    success: true,
    data: {
      input,
      domain,
      email_intel,
      rdap,
      tech_stack,
      partial_errors: partialErrors,
    },
  })
})

export default v1
