import { Hono } from 'hono'
import { marked } from 'marked'
import indexMd from '../../docs/index.md'
import emailIntelMd from '../../docs/email-intel.md'
import rdapMd from '../../docs/rdap.md'
import techStackMd from '../../docs/tech-stack.md'
import enrichMd from '../../docs/enrich.md'
import type { AppEnv } from '../types'

type DocPage = {
  slug: string
  label: string
  navLabel: string
  method?: string
  path?: string
  markdown: string
}

const DOC_PAGES: readonly DocPage[] = [
  {
    slug: 'index',
    label: 'Overview',
    navLabel: 'Overview',
    markdown: indexMd,
  },
  {
    slug: 'email-intel',
    label: 'Email & DNS Intelligence',
    navLabel: 'Email Intel',
    method: 'GET',
    path: '/v1/domain/email-intel',
    markdown: emailIntelMd,
  },
  {
    slug: 'rdap',
    label: 'RDAP Domain Lookup',
    navLabel: 'RDAP',
    method: 'GET',
    path: '/v1/domain/rdap',
    markdown: rdapMd,
  },
  {
    slug: 'tech-stack',
    label: 'Website Tech Stack',
    navLabel: 'Tech Stack',
    method: 'GET',
    path: '/v1/domain/tech-stack',
    markdown: techStackMd,
  },
  {
    slug: 'enrich',
    label: 'Domain Enrichment',
    navLabel: 'Enrich',
    method: 'GET',
    path: '/v1/domain/enrich',
    markdown: enrichMd,
  },
]

const pageHref = (page: DocPage): string => (page.slug === 'index' ? '/dock' : `/dock/${page.slug}`)

function renderMarkdown(markdown: string): string {
  return marked.parse(markdown, { async: false, gfm: true, breaks: false }) as string
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

function renderNav(activeSlug: string): string {
  return DOC_PAGES.map((page) => {
    const active = page.slug === activeSlug
    if (page.slug === 'index') {
      return `<a class="nav-link${active ? ' active' : ''}" href="${pageHref(page)}"${active ? ' aria-current="page"' : ''}>
        <span class="nav-label">${escapeHtml(page.navLabel)}</span>
      </a>`
    }
    return `<a class="nav-link${active ? ' active' : ''}" href="${pageHref(page)}"${active ? ' aria-current="page"' : ''}>
      <span class="nav-label">${escapeHtml(page.navLabel)}</span>
      <span class="nav-path"><span class="method">${escapeHtml(page.method ?? 'GET')}</span><span class="route">${escapeHtml(page.path ?? '')}</span></span>
    </a>`
  }).join('\n')
}

function renderPager(page: DocPage): string {
  const index = DOC_PAGES.findIndex((p) => p.slug === page.slug)
  const prev = index > 0 ? DOC_PAGES[index - 1] : null
  const next = index >= 0 && index < DOC_PAGES.length - 1 ? DOC_PAGES[index + 1] : null

  const prevHtml = prev
    ? `<a class="pager-link pager-prev" href="${pageHref(prev)}"><span class="pager-dir">Previous</span><span class="pager-title">${escapeHtml(prev.label)}</span></a>`
    : '<span></span>'
  const nextHtml = next
    ? `<a class="pager-link pager-next" href="${pageHref(next)}"><span class="pager-dir">Next</span><span class="pager-title">${escapeHtml(next.label)}</span></a>`
    : '<span></span>'

  return `<nav class="pager" aria-label="Documentation pages">${prevHtml}${nextHtml}</nav>`
}

const STYLES = `
:root {
  --bg: #0b0d10;
  --bg-elevated: #0f1216;
  --surface: #11151a;
  --surface-2: #151a21;
  --border: #1f252e;
  --border-strong: #2a323d;
  --text: #e6e9ee;
  --text-soft: #c3cad5;
  --muted: #8a94a3;
  --accent: #79a8ff;
  --accent-soft: rgba(121, 168, 255, 0.1);
  --green: #34d399;
  --green-soft: rgba(52, 211, 153, 0.12);
  --code-bg: #0a0c0f;
  --inline-bg: #171c23;
  --radius: 8px;
  --font-sans: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace;
}
* { box-sizing: border-box; }
html { scroll-behavior: smooth; background: var(--bg); color-scheme: dark; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: var(--font-sans);
  font-size: 15px;
  line-height: 1.7;
  -webkit-font-smoothing: antialiased;
  text-rendering: optimizeLegibility;
}
::selection { background: rgba(121, 168, 255, 0.25); color: #fff; }
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; text-underline-offset: 3px; }

.layout { display: flex; min-height: 100vh; }

.sidebar {
  width: 272px;
  flex-shrink: 0;
  background: var(--bg-elevated);
  border-right: 1px solid var(--border);
  padding: 22px 14px;
  position: sticky;
  top: 0;
  height: 100vh;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
}
.brand { display: flex; align-items: center; gap: 11px; padding: 2px 10px 22px; color: inherit; text-decoration: none; }
.brand:hover { text-decoration: none; }
.brand-mark {
  width: 30px; height: 30px; border-radius: 7px; flex-shrink: 0;
  background: var(--surface-2); border: 1px solid var(--border-strong);
  display: grid; place-items: center; color: var(--accent);
  font-family: var(--font-mono); font-size: 12px; font-weight: 700; letter-spacing: -0.02em;
}
.brand-name { color: var(--text); font-size: 14px; font-weight: 600; line-height: 1.3; }
.brand-sub { color: var(--muted); font-size: 12px; line-height: 1.4; }

.nav-title {
  font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em;
  color: #6f7a8a; font-weight: 600; padding: 0 10px 10px;
}
.nav-links { display: flex; flex-direction: column; gap: 2px; }
.nav-link {
  display: flex; flex-direction: column; gap: 3px;
  padding: 8px 10px; border-radius: 6px; color: var(--text-soft);
  font-size: 14px; text-decoration: none;
  border-left: 2px solid transparent;
  transition: background 0.12s ease, color 0.12s ease;
}
.nav-link:hover { background: var(--surface-2); color: var(--text); text-decoration: none; }
.nav-link.active { background: var(--surface-2); color: #fff; border-left-color: var(--accent); }
.nav-label { font-weight: 500; }
.nav-path {
  display: flex; align-items: center; gap: 6px; flex-wrap: wrap;
  font-family: var(--font-mono); font-size: 10.5px; color: var(--muted);
}
.method {
  color: var(--green); background: var(--green-soft);
  font-size: 9.5px; font-weight: 700; padding: 1px 5px; border-radius: 4px; letter-spacing: 0.04em;
}
.route { overflow-wrap: anywhere; }
.sidebar-foot {
  margin-top: auto; padding: 18px 10px 0; border-top: 1px solid var(--border);
  color: #6f7a8a; font-size: 12px; line-height: 1.6;
}
.sidebar-foot code { color: var(--muted); font-family: var(--font-mono); font-size: 11px; }

.main { flex: 1; min-width: 0; padding: 46px clamp(20px, 5vw, 64px) 72px; }
.main-inner { max-width: 840px; margin: 0 auto; }

.topline {
  display: flex; align-items: center; justify-content: space-between; gap: 12px;
  margin-bottom: 26px; padding-bottom: 16px; border-bottom: 1px solid var(--border);
  font-size: 12.5px; color: var(--muted);
}
.crumb { display: inline-flex; align-items: center; gap: 7px; font-family: var(--font-mono); font-size: 12px; }
.crumb strong { color: var(--text-soft); font-weight: 500; }
.version-tag {
  font-family: var(--font-mono); font-size: 11px; color: var(--muted);
  border: 1px solid var(--border); border-radius: 5px; padding: 2px 7px; background: var(--surface);
}

.doc h1 {
  margin: 0 0 16px; font-size: clamp(25px, 3.2vw, 31px); line-height: 1.25;
  font-weight: 650; letter-spacing: -0.025em; color: #f2f4f8;
}
.doc h1 + p > code:only-child {
  display: inline-block; margin: 0 0 10px; background: var(--surface-2);
  border: 1px solid var(--border-strong); color: var(--green);
  font-size: 13px; padding: 4px 10px; border-radius: 6px;
}
.doc h2 {
  margin: 40px 0 14px; font-size: 19px; line-height: 1.35; font-weight: 600;
  letter-spacing: -0.01em; color: #edf0f5; padding-bottom: 9px; border-bottom: 1px solid var(--border);
}
.doc h3 { margin: 28px 0 10px; font-size: 15.5px; font-weight: 600; color: #e4e8ef; }
.doc p { margin: 12px 0; color: var(--text-soft); }
.doc strong { color: var(--text); font-weight: 600; }
.doc ul, .doc ol { margin: 12px 0; padding-left: 22px; color: var(--text-soft); }
.doc li { margin: 5px 0; }
.doc li::marker { color: #6f7a8a; }
.doc hr { border: 0; border-top: 1px solid var(--border); margin: 32px 0; }
.doc code:not(pre code) {
  background: var(--inline-bg); border: 1px solid var(--border);
  border-radius: 5px; padding: 1.5px 6px; color: #d6e2f5;
  font-family: var(--font-mono); font-size: 0.86em; overflow-wrap: anywhere;
}
.doc pre {
  position: relative; margin: 16px 0 22px; padding: 16px 18px;
  background: var(--code-bg); border: 1px solid var(--border); border-radius: var(--radius);
  overflow-x: auto; font-size: 13px; line-height: 1.65;
}
.doc pre code {
  font-family: var(--font-mono); background: transparent; border: 0; padding: 0;
  color: #cfd8e6; font-size: inherit; white-space: pre;
}
.copy-btn {
  position: absolute; top: 8px; right: 8px;
  background: #161b22; color: var(--muted);
  border: 1px solid var(--border-strong); border-radius: 5px;
  padding: 3px 8px; font-family: var(--font-sans); font-size: 11px; cursor: pointer;
  opacity: 0; transition: opacity 0.12s ease, color 0.12s ease, border-color 0.12s ease;
}
.doc pre:hover .copy-btn, .copy-btn:focus-visible { opacity: 1; }
.copy-btn:hover { color: var(--text); border-color: #3a4552; }
.copy-btn.copied { color: var(--green); border-color: rgba(52, 211, 153, 0.4); }
.table-wrap { margin: 16px 0 22px; overflow-x: auto; border: 1px solid var(--border); border-radius: var(--radius); }
.doc table { width: 100%; border-collapse: collapse; font-size: 13.5px; }
.doc th, .doc td { padding: 9px 13px; text-align: left; vertical-align: top; border-bottom: 1px solid var(--border); }
.doc th { background: var(--surface); color: var(--text-soft); font-size: 12px; font-weight: 600; letter-spacing: 0.02em; white-space: nowrap; }
.doc td { color: var(--text-soft); }
.doc tr:last-child td { border-bottom: 0; }
.doc tr:nth-child(even) td { background: rgba(255, 255, 255, 0.015); }
.doc td code, .doc th code { white-space: nowrap; overflow-wrap: normal; }
.doc td code { background: transparent; border: 0; padding: 0; color: #c9d6ea; }
.doc blockquote {
  margin: 16px 0; padding: 10px 16px; border-left: 2px solid var(--accent);
  background: var(--accent-soft); border-radius: 0 6px 6px 0; color: var(--text-soft);
}
.doc blockquote p { margin: 4px 0; }

.doc-footer {
  margin-top: 40px; padding-top: 20px; border-top: 1px solid var(--border);
  display: flex; flex-direction: column; gap: 22px;
}
.source-row { display: flex; justify-content: flex-end; }
.source-link { font-family: var(--font-mono); font-size: 11.5px; color: #6f7a8a; }
.source-link:hover { color: var(--accent); }
.pager { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
.pager-link {
  display: flex; flex-direction: column; gap: 3px;
  padding: 12px 14px; border: 1px solid var(--border); border-radius: var(--radius);
  background: var(--bg-elevated); text-decoration: none;
  transition: border-color 0.12s ease, background 0.12s ease;
}
.pager-link:hover { border-color: var(--border-strong); background: var(--surface); text-decoration: none; }
.pager-next { text-align: right; }
.pager-dir { font-size: 11px; text-transform: uppercase; letter-spacing: 0.07em; color: #6f7a8a; font-weight: 600; }
.pager-title { color: var(--text-soft); font-size: 13.5px; font-weight: 500; }
.pager-link:hover .pager-title { color: #fff; }

.site-foot { margin-top: 28px; color: #5f6a79; font-size: 11.5px; text-align: center; }

@media (max-width: 860px) {
  .layout { flex-direction: column; }
  .sidebar {
    width: 100%; height: auto; position: sticky; top: 0; z-index: 10;
    padding: 12px 14px; border-right: 0; border-bottom: 1px solid var(--border);
    flex-direction: row; align-items: center; gap: 14px; overflow-x: auto;
  }
  .brand { padding: 0; flex-shrink: 0; }
  .brand-sub, .nav-title, .sidebar-foot { display: none; }
  .nav-links { flex-direction: row; align-items: center; gap: 4px; }
  .nav-link { flex-direction: row; align-items: center; white-space: nowrap; padding: 6px 9px; border-left: 0; }
  .nav-path { display: none; }
  .main { padding: 28px 18px 56px; }
  .topline { margin-bottom: 20px; }
  .doc h2 { margin-top: 32px; }
  .pager { grid-template-columns: 1fr; }
  .pager-next { text-align: left; }
  .copy-btn { opacity: 0.7; }
}
`

function buildHtml(page: DocPage): string {
  const title = page.slug === 'index' ? 'API Documentation' : `${page.label} · API Documentation`
  const activeIndex = DOC_PAGES.findIndex((p) => p.slug === page.slug)
  const pageCounter = String(activeIndex + 1).padStart(2, '0')

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(title)} — Domain Intelligence API</title>
  <meta name="description" content="Documentation for the Domain Intelligence API: email and DNS intelligence, RDAP lookup, website tech stack detection, and domain enrichment." />
  <meta name="color-scheme" content="dark" />
  <style>${STYLES}</style>
</head>
<body>
  <div class="layout">
    <aside class="sidebar">
      <a class="brand" href="/dock" aria-label="Documentation home">
        <div class="brand-mark">DI</div>
        <div>
          <div class="brand-name">Domain Intelligence</div>
          <div class="brand-sub">API Documentation</div>
        </div>
      </a>
      <div class="nav-title">Main Endpoints</div>
      <nav class="nav-links" aria-label="Documentation pages">
        ${renderNav(page.slug)}
      </nav>
      <div class="sidebar-foot">
        Source files: <code>docs/*.md</code><br />
        Rendered automatically at <code>/dock</code>.
      </div>
    </aside>
    <main class="main">
      <div class="main-inner">
        <div class="topline">
          <div class="crumb"><span>Docs</span><span>/</span><strong>${escapeHtml(page.label)}</strong></div>
          <div class="version-tag">v1 · ${pageCounter}/${String(DOC_PAGES.length).padStart(2, '0')}</div>
        </div>
        <article class="doc">
          ${renderMarkdown(page.markdown)}
        </article>
        <footer class="doc-footer">
          <div class="source-row">
            <a class="source-link" href="/dock/${page.slug}.md">View Markdown source</a>
          </div>
          ${renderPager(page)}
        </footer>
        <div class="site-foot">Domain Intelligence API</div>
      </div>
    </main>
  </div>
  <script>
    (function () {
      document.querySelectorAll('.doc pre').forEach(function (pre) {
        var btn = document.createElement('button');
        btn.className = 'copy-btn';
        btn.type = 'button';
        btn.textContent = 'Copy';
        btn.setAttribute('aria-label', 'Copy code');
        btn.addEventListener('click', function () {
          var code = pre.querySelector('code');
          var text = code ? code.innerText : pre.innerText;
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(text).then(function () {
              btn.textContent = 'Copied';
              btn.classList.add('copied');
              setTimeout(function () {
                btn.textContent = 'Copy';
                btn.classList.remove('copied');
              }, 1500);
            }).catch(function () {});
          }
        });
        pre.appendChild(btn);
      });

      document.querySelectorAll('.doc table').forEach(function (table) {
        if (table.parentElement && table.parentElement.classList.contains('table-wrap')) return;
        var wrap = document.createElement('div');
        wrap.className = 'table-wrap';
        table.parentNode.insertBefore(wrap, table);
        wrap.appendChild(table);
      });
    })();
  </script>
</body>
</html>`
}

const docs = new Hono<AppEnv>()

// Documentation pages: /dock renders the overview, /dock/:slug renders one endpoint page.
docs.get('/', (c) => {
  const overview = DOC_PAGES[0]!
  return c.html(buildHtml(overview))
})

docs.get('/:slug', (c) => {
  const slug = c.req.param('slug')

  // Raw Markdown source: /dock/<slug>.md
  if (slug.endsWith('.md')) {
    const rawSlug = slug.slice(0, -3)
    const page = DOC_PAGES.find((p) => p.slug === rawSlug)
    if (!page) {
      return c.json(
        {
          success: false,
          error: {
            code: 'NOT_FOUND',
            message: `Documentation page not found: ${slug}`,
          },
        },
        404,
      )
    }
    return c.text(page.markdown, 200, {
      'content-type': 'text/markdown; charset=utf-8',
      'cache-control': 'public, max-age=300',
    })
  }

  const page = DOC_PAGES.find((p) => p.slug === slug)
  if (!page) {
    return c.json(
      {
        success: false,
        error: {
          code: 'NOT_FOUND',
          message: `Documentation page not found: ${slug}`,
        },
      },
      404,
    )
  }

  return c.html(buildHtml(page))
})

export default docs
