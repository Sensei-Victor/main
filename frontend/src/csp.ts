/**
 * Content Security Policy (CSP) builder.
 *
 * The policy is assembled at runtime so that environment-specific origins
 * (VITE_API_BASE, VITE_STELLAR_RPC_URL) can be injected without hard-coding
 * production URLs into the source tree.
 *
 * Design decisions
 * ────────────────
 * • script-src uses 'strict-dynamic' + a nonce on the entry-point <script>
 *   so that Vite-generated chunks (loaded via importScripts / dynamic import)
 *   are allowed without needing 'unsafe-inline' or a wildcard.
 *   'wasm-unsafe-eval' is required by @aztec/bb.js (UltraHonkBackend) which
 *   compiles WebAssembly at runtime.  No raw JS eval is needed.
 * • connect-src lists every fetch() target explicitly:
 *     – the backend API   (VITE_API_BASE)
 *     – the Stellar RPC   (VITE_STELLAR_RPC_URL)
 *     – Freighter's extension messaging uses postMessage, not fetch, so it
 *       does not need a connect-src entry; but its chrome-extension origin
 *       must be in connect-src when any future XHR/WS targets it.
 * • worker-src 'self' blob: — @aztec/bb.js spawns WASM workers via blob URLs.
 * • child-src  'self' blob: — same reasoning; belt-and-suspenders for older
 *   browser interpretations of worker-src.
 * • img-src 'self' data: — favicon SVG + inline data URIs used by the UI.
 * • frame-ancestors 'none' — the app must never be embedded as an iframe;
 *   this prevents clickjacking / credential-overlay attacks.
 * • base-uri 'self' — prevents a rogue <base> tag from hijacking relative URLs.
 * • form-action 'self' — no plain HTML form submissions leave the origin.
 * • object-src 'none' — disables Flash and other plugin types entirely.
 */

export const DEFAULT_API_BASE = 'http://127.0.0.1:5050'
export const DEFAULT_STELLAR_RPC_URL = 'https://soroban-testnet.stellar.org'
export const NGINX_API_ORIGIN_PLACEHOLDER = '$VITE_API_BASE'
export const NGINX_RPC_ORIGIN_PLACEHOLDER = '$VITE_STELLAR_RPC_URL'

export const REQUIRED_NGINX_SECURITY_HEADERS = [
  'X-Content-Type-Options',
  'Referrer-Policy',
  'X-Frame-Options',
  'Cross-Origin-Resource-Policy',
  'Cross-Origin-Opener-Policy',
  'Cross-Origin-Embedder-Policy',
  'Content-Security-Policy',
] as const

const BROAD_CONNECT_SCHEMES = new Set(['http:', 'https:', 'ws:', 'wss:'])

export type CspOptions = {
  /** Origin of the backend API, e.g. "https://api.example.com". No trailing slash. */
  apiBase: string
  /** Origin of the Stellar RPC server, e.g. "https://soroban-testnet.stellar.org". */
  stellarRpcUrl: string
  /**
   * HTML nonce placed on the entry-point <script> tag.  When provided the
   * policy includes "'nonce-<value>'" in script-src so that browsers accept
   * the bootstrapped module without 'unsafe-inline'.  Pass an empty string
   * (or omit) to omit the nonce directive (useful in unit tests / CSP-report
   * only mode).
   */
  nonce?: string
}

/**
 * Parse a URL string and return just its origin ("scheme://host[:port]").
 * Returns the input unchanged when it is already an origin or an unrecognised
 * value (the caller handles that via policy validation).
 */
export function extractOrigin(url: string): string {
  try {
    return new URL(url).origin
  } catch {
    return url
  }
}

/**
 * Build and return the Content-Security-Policy header value.
 *
 * @example
 * const policy = buildCsp({
 *   apiBase: 'https://api.harpocrates.example',
 *   stellarRpcUrl: 'https://soroban-testnet.stellar.org',
 *   nonce: 'abc123',
 * })
 * // use as: Content-Security-Policy: <policy>
 */
export function buildCsp({ apiBase, stellarRpcUrl, nonce }: CspOptions): string {
  const apiOrigin = extractOrigin(apiBase)
  const rpcOrigin = extractOrigin(stellarRpcUrl)

  const nonceToken = nonce ? ` 'nonce-${nonce}'` : ''

  const directives: Record<string, string> = {
    // Scripts: nonce on entry-point, strict-dynamic for Vite chunks, WASM eval only.
    'script-src': `'self'${nonceToken} 'strict-dynamic' 'wasm-unsafe-eval'`,

    // Styles: bundled CSS only — no external sheets, no inline style attributes.
    'style-src': "'self'",

    // Connections: backend API + Stellar RPC only; everything else is blocked.
    'connect-src': `'self' ${apiOrigin} ${rpcOrigin}`,

    // Workers: @aztec/bb.js launches WASM workers from blob: URLs.
    'worker-src': "'self' blob:",

    // belt-and-suspenders for older browsers that ignore worker-src.
    'child-src': "'self' blob:",

    // Images: favicon SVG (same-origin) and any data: URIs the UI generates.
    'img-src': "'self' data:",

    // Fonts: all fonts are self-hosted (bundled by Vite).
    'font-src': "'self'",

    // No plugins.
    'object-src': "'none'",

    // Prevents framing / clickjacking.
    'frame-ancestors': "'none'",

    // No iframes inside the app.
    'frame-src': "'none'",

    // Prevents base-tag hijacking.
    'base-uri': "'self'",

    // Plain form submissions stay on the same origin.
    'form-action': "'self'",
  }

  return Object.entries(directives)
    .map(([directive, value]) => `${directive} ${value}`)
    .join('; ')
}

/**
 * Validate a built policy string.  Returns an array of violation messages;
 * an empty array means the policy is considered safe.
 *
 * Checks performed:
 *  – No wildcard (*) in any directive value.
 *  – No 'unsafe-inline' (script/style).
 *  – No 'unsafe-eval' (only 'wasm-unsafe-eval' is allowed).
 *  – frame-ancestors is present.
 *  – object-src is 'none'.
 *  – connect-src does not fall back to the default-src wildcard.
 */
export function validateCsp(policy: string): string[] {
  const violations: string[] = []

  // Split on ";" and parse each directive.
  const directiveMap: Record<string, string[]> = {}
  for (const part of policy.split(';')) {
    const tokens = part.trim().split(/\s+/)
    if (tokens.length === 0 || !tokens[0]) continue
    directiveMap[tokens[0].toLowerCase()] = tokens.slice(1)
  }

  function values(name: string): string[] {
    return directiveMap[name] ?? []
  }

  // Wildcard check across all directives.
  for (const [directive, vals] of Object.entries(directiveMap)) {
    if (vals.includes('*')) {
      violations.push(`${directive} contains a wildcard (*)`)
    }
  }

  // unsafe-inline in script-src or style-src.
  if (values('script-src').includes("'unsafe-inline'")) {
    violations.push("script-src contains 'unsafe-inline'")
  }
  if (values('style-src').includes("'unsafe-inline'")) {
    violations.push("style-src contains 'unsafe-inline'")
  }

  // unsafe-eval (wasm-unsafe-eval is allowed; raw unsafe-eval is not).
  if (values('script-src').includes("'unsafe-eval'")) {
    violations.push("script-src contains 'unsafe-eval'; use 'wasm-unsafe-eval' instead")
  }

  // frame-ancestors must be present.
  if (!directiveMap['frame-ancestors']) {
    violations.push("frame-ancestors directive is missing")
  }

  // object-src must be 'none'.
  const objectSrc = values('object-src')
  if (!objectSrc.includes("'none'")) {
    violations.push("object-src must be 'none'")
  }

  // connect-src must be present (no fallback to a permissive default-src).
  if (!directiveMap['connect-src']) {
    violations.push("connect-src directive is missing")
  } else {
    for (const token of values('connect-src')) {
      if (BROAD_CONNECT_SCHEMES.has(token.toLowerCase())) {
        violations.push(`connect-src contains broad scheme wildcard (${token})`)
      }
    }
  }

  return violations
}

/**
 * Build the templated Content-Security-Policy header value used in `nginx.conf`.
 * Uses the `$VITE_API_BASE` and `$VITE_STELLAR_RPC_URL` placeholders so the
 * nginx config and runtime builder share a single canonical policy definition.
 */
export function buildNginxCspTemplate(): string {
  return buildCsp({
    apiBase: NGINX_API_ORIGIN_PLACEHOLDER,
    stellarRpcUrl: NGINX_RPC_ORIGIN_PLACEHOLDER,
  })
}

function resolveConcreteOrigin(rawValue: string | undefined, fallback: string, label: string): string {
  const candidate = (rawValue ?? '').trim() || fallback
  let parsed: URL
  try {
    parsed = new URL(candidate)
  } catch {
    throw new Error(`Invalid ${label} origin: "${candidate}"`)
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported ${label} protocol: "${parsed.protocol}"`)
  }
  return parsed.origin
}

/**
 * Render an nginx config template by substituting `$VITE_API_BASE` and
 * `$VITE_STELLAR_RPC_URL` with normalized origins (`scheme://host[:port]`).
 */
export function renderNginxCspConfig(
  nginxTemplate: string,
  options: Partial<Pick<CspOptions, 'apiBase' | 'stellarRpcUrl'>> = {},
): string {
  const apiOrigin = resolveConcreteOrigin(options.apiBase, DEFAULT_API_BASE, 'VITE_API_BASE')
  const rpcOrigin = resolveConcreteOrigin(
    options.stellarRpcUrl,
    DEFAULT_STELLAR_RPC_URL,
    'VITE_STELLAR_RPC_URL',
  )

  return nginxTemplate
    .replaceAll(NGINX_API_ORIGIN_PLACEHOLDER, apiOrigin)
    .replaceAll(NGINX_RPC_ORIGIN_PLACEHOLDER, rpcOrigin)
}

export interface ParsedNginxHeader {
  value: string
  always: boolean
}

export interface ParsedNginxLocation {
  label: string
  modifier: string
  pattern: string
  headers: Map<string, ParsedNginxHeader>
}

export interface ParsedNginxSecurityConfig {
  serverHeaders: Map<string, ParsedNginxHeader>
  locations: ParsedNginxLocation[]
}

const ADD_HEADER_RE = /^add_header\s+([\w-]+)\s+"([^"]+)"(?:\s+(always))?;$/i

/**
 * Parse server-level and location-level `add_header` directives from an nginx
 * server block configuration.
 */
export function parseNginxHeaderBlocks(nginxConf: string): ParsedNginxSecurityConfig {
  const serverHeaders = new Map<string, ParsedNginxHeader>()
  const locations: ParsedNginxLocation[] = []

  let inLocation = false
  let currentModifier = ''
  let currentPattern = ''
  let currentHeaders = new Map<string, ParsedNginxHeader>()

  for (const rawLine of nginxConf.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line || line.startsWith('#')) continue

    const locationMatch = line.match(/^location\s+(\^~\s+|~\*\s+|~|=|)(.*?)\s*\{$/)
    if (locationMatch) {
      inLocation = true
      currentModifier = locationMatch[1].trim()
      currentPattern = locationMatch[2].trim()
      currentHeaders = new Map<string, ParsedNginxHeader>()
      continue
    }

    if (inLocation) {
      if (line === '}') {
        inLocation = false
        const label = currentModifier ? `${currentModifier} ${currentPattern}` : currentPattern
        locations.push({
          label,
          modifier: currentModifier,
          pattern: currentPattern,
          headers: currentHeaders,
        })
        continue
      }

      const headerMatch = line.match(ADD_HEADER_RE)
      if (headerMatch) {
        const [, name, value, alwaysFlag] = headerMatch
        currentHeaders.set(name, { value, always: Boolean(alwaysFlag) })
      }
    } else {
      const headerMatch = line.match(ADD_HEADER_RE)
      if (headerMatch) {
        const [, name, value, alwaysFlag] = headerMatch
        serverHeaders.set(name, { value, always: Boolean(alwaysFlag) })
      }
    }
  }

  return { serverHeaders, locations }
}

/**
 * Verify that `nginx.conf` serves the expected CSP from `csp.ts` and that no
 * `location` block drifts from the server-level shared security header set.
 *
 * Returns an array of drift/violation messages; an empty array means all
 * blocks match the shared security header set.
 */
export function checkNginxSecurityHeaderDrift(
  nginxConf: string,
  expectedCsp: string = buildNginxCspTemplate(),
): string[] {
  const violations: string[] = []
  const { serverHeaders, locations } = parseNginxHeaderBlocks(nginxConf)

  for (const header of REQUIRED_NGINX_SECURITY_HEADERS) {
    const entry = serverHeaders.get(header)
    if (!entry) {
      violations.push(`server block is missing required security header: ${header}`)
    } else if (!entry.always) {
      violations.push(`server block header ${header} is missing the 'always' flag`)
    }
  }

  const serverCsp = serverHeaders.get('Content-Security-Policy')
  if (serverCsp) {
    if (serverCsp.value !== expectedCsp) {
      violations.push(
        `server block Content-Security-Policy drifted from csp.ts (expected "${expectedCsp}", got "${serverCsp.value}")`,
      )
    }
    for (const cspViolation of validateCsp(serverCsp.value)) {
      violations.push(`server block Content-Security-Policy violation: ${cspViolation}`)
    }
  }

  if (locations.length === 0) {
    violations.push('nginx.conf defines no location blocks')
  }

  for (const loc of locations) {
    // nginx only inherits server-level add_header directives into a location
    // block when that location defines zero add_header directives of its own.
    if (loc.headers.size === 0) continue

    for (const header of REQUIRED_NGINX_SECURITY_HEADERS) {
      const expected = serverHeaders.get(header)
      const actual = loc.headers.get(header)

      if (!actual) {
        violations.push(`location [${loc.label}] is missing shared security header: ${header}`)
        continue
      }
      if (!actual.always) {
        violations.push(`location [${loc.label}] header ${header} is missing the 'always' flag`)
      }
      if (expected && actual.value !== expected.value) {
        violations.push(
          `location [${loc.label}] header ${header} drifted from server block (expected "${expected.value}", got "${actual.value}")`,
        )
      }
    }
  }

  return violations
}

/**
 * Convenience wrapper: build the policy from `import.meta.env` values.
 * Intended for use inside the browser bundle (not in tests).
 */
export function buildCspFromEnv(nonce?: string): string {
  /* c8 ignore next 4 – covered by integration; unit tests call buildCsp directly */
  return buildCsp({
    apiBase: import.meta.env.VITE_API_BASE ?? DEFAULT_API_BASE,
    stellarRpcUrl: import.meta.env.VITE_STELLAR_RPC_URL ?? DEFAULT_STELLAR_RPC_URL,
    nonce,
  })
}
