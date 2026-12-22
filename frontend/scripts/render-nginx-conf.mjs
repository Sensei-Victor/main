/**
 * Render `nginx.conf` by substituting `$VITE_API_BASE` and
 * `$VITE_STELLAR_RPC_URL` with normalized origins (`scheme://host[:port]`).
 *
 * Usage:
 *   node scripts/render-nginx-conf.mjs [inputPath] [outputPath]
 *
 * Defaults:
 *   VITE_API_BASE        = http://127.0.0.1:5050
 *   VITE_STELLAR_RPC_URL = https://soroban-testnet.stellar.org
 */
import { readFileSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const DEFAULT_API_BASE = 'http://127.0.0.1:5050'
const DEFAULT_STELLAR_RPC_URL = 'https://soroban-testnet.stellar.org'

function resolveConcreteOrigin(rawValue, fallback, label) {
  const candidate = (rawValue ?? '').trim() || fallback
  let parsed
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

const here = dirname(fileURLToPath(import.meta.url))
const frontendRoot = resolve(here, '..')

const inputPath = resolve(frontendRoot, process.argv[2] ?? 'nginx.conf')
const outputPath = process.argv[3] ? resolve(frontendRoot, process.argv[3]) : null

const apiOrigin = resolveConcreteOrigin(process.env.VITE_API_BASE, DEFAULT_API_BASE, 'VITE_API_BASE')
const rpcOrigin = resolveConcreteOrigin(
  process.env.VITE_STELLAR_RPC_URL,
  DEFAULT_STELLAR_RPC_URL,
  'VITE_STELLAR_RPC_URL',
)

const template = readFileSync(inputPath, 'utf8')
const rendered = template
  .replaceAll('$VITE_API_BASE', apiOrigin)
  .replaceAll('$VITE_STELLAR_RPC_URL', rpcOrigin)

if (rendered.includes('$VITE_API_BASE') || rendered.includes('$VITE_STELLAR_RPC_URL')) {
  throw new Error('Rendered nginx config still contains unreplaced origin placeholders')
}

if (outputPath) {
  writeFileSync(outputPath, rendered, 'utf8')
} else {
  process.stdout.write(rendered)
}
