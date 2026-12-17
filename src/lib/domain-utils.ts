/** Lowercase hostname, trim whitespace and trailing dots. */
export function normalizeHost(host: string): string {
  return host.trim().toLowerCase().replace(/\.+$/, '')
}

/** True when host equals suffix or is a subdomain of suffix (label boundary aware). */
export function hostMatchesSuffix(host: string, suffix: string): boolean {
  const h = normalizeHost(host)
  const s = normalizeHost(suffix)
  if (!h || !s) return false
  return h === s || h.endsWith(`.${s}`)
}

export function hostMatchesAnySuffix(host: string, suffixes: readonly string[]): boolean {
  return suffixes.some((suffix) => hostMatchesSuffix(host, suffix))
}

export function uniqueStrings(values: Iterable<string>): string[] {
  return [...new Set(values)]
}

export function truncate(value: string, maxLength: number): string {
  if (value.length <= maxLength) return value
  return `${value.slice(0, maxLength)}…`
}
