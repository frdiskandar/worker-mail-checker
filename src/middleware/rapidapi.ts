import type { MiddlewareHandler } from 'hono'
import { AppError } from '../lib/errors'
import type { AppEnv } from '../types'

function constantTimeEqual(a: string, b: string): boolean {
  const encoder = new TextEncoder()
  const ab = encoder.encode(a)
  const bb = encoder.encode(b)
  const maxLen = Math.max(ab.length, bb.length)
  let diff = ab.length ^ bb.length
  for (let i = 0; i < maxLen; i++) {
    diff |= (ab[i] ?? 0) ^ (bb[i] ?? 0)
  }
  return diff === 0
}

/**
 * Enforces X-RapidAPI-Proxy-Secret so the API cannot be called directly
 * bypassing RapidAPI billing. Validation is skipped in development mode.
 */
export function rapidApiProxyGuard(): MiddlewareHandler<AppEnv> {
  return async (c, next) => {
    const mode = (c.env.ENVIRONMENT ?? 'production').toLowerCase()
    const isDevelopment = mode === 'development' || mode === 'local'

    if (isDevelopment) {
      await next()
      return
    }

    const expected = c.env.RAPIDAPI_PROXY_SECRET ?? ''
    if (!expected) {
      throw new AppError(
        500,
        'SERVER_MISCONFIGURED',
        'RAPIDAPI_PROXY_SECRET is not configured for production mode',
      )
    }

    const provided = c.req.header('x-rapidapi-proxy-secret') ?? ''
    if (!provided || !constantTimeEqual(provided, expected)) {
      throw new AppError(401, 'UNAUTHORIZED', 'Missing or invalid x-rapidapi-proxy-secret header')
    }

    await next()
  }
}
