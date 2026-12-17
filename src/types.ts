// Tipe binding Cloudflare. `CloudflareBindings` di-generate otomatis oleh:
//   npm run cf-typegen
// Tambahkan secret manual di sini karena secret tidak ikut ter-generate dari wrangler.jsonc.
export type AppEnv = {
  Bindings: CloudflareBindings & {
    RAPIDAPI_PROXY_SECRET: string
  }
}
