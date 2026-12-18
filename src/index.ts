import { Hono } from 'hono'
import { cors } from 'hono/cors'
import type { ContentfulStatusCode } from 'hono/utils/http-status'
import { AppError } from './lib/errors'
import { rapidApiProxyGuard } from './middleware/rapidapi'
import docs from './routes/docs'
import v1 from './routes/v1'
import type { AppEnv } from './types'

const app = new Hono<AppEnv>()

app.use('*', cors())
app.use('*', async (c, next) => {
  const start = Date.now()
  await next()
  const ms = Date.now() - start
  console.log(`${c.req.method} ${c.req.path} -> ${c.res.status} (${ms}ms)`)
})

// RapidAPI proxy-secret validation applies only to /v1/* and is skipped in dev mode.
app.use('/v1/*', rapidApiProxyGuard())

app.get('/', (c) => {
  return c.json({
    success: true,
    data: {
      name: c.env.APP_NAME,
      message: 'Domain intelligence REST API for email, RDAP, and website tech stack lookups',
      version: 'v1',
      docs: 'GET /dock',
      endpoints: {
        email_intel: 'GET /v1/domain/email-intel?domain=example.com[&dkim_selector=...]',
        rdap: 'GET /v1/domain/rdap?domain=example.com',
        tech_stack: 'GET /v1/domain/tech-stack?domain=example.com',
        enrich: 'GET /v1/domain/enrich?domain=example.com',
      },
    },
  })
})

app.get('/health', (c) => {
  return c.json({
    success: true,
    data: {
      status: 'ok',
      timestamp: new Date().toISOString(),
    },
  })
})

app.route('/v1', v1)
app.route('/dock', docs)
app.get('/docs', (c) => c.redirect('/dock', 302))

app.notFound((c) => {
  return c.json(
    {
      success: false,
      error: {
        code: 'NOT_FOUND',
        message: `Route not found: ${c.req.method} ${c.req.path}`,
      },
    },
    404,
  )
})

app.onError((err, c) => {
  if (err instanceof AppError) {
    const errorBody: Record<string, unknown> = {
      code: err.code,
      message: err.message,
    }
    if (err.details !== undefined) errorBody.details = err.details

    return c.json({ success: false, error: errorBody }, err.status as ContentfulStatusCode)
  }

  console.error('Unhandled error:', err)
  return c.json(
    {
      success: false,
      error: {
        code: 'INTERNAL_ERROR',
        message: 'Internal Server Error',
      },
    },
    500,
  )
})

export default app
