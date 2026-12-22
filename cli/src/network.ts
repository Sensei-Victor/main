import { Networks } from '@stellar/stellar-sdk'
import { CliUsageError } from './args.js'

/** Network used when `--network` is not given. */
export const DEFAULT_NETWORK_PASSPHRASE: string = Networks.TESTNET

export const NETWORK_ALIASES: Record<string, string> = {
  testnet: Networks.TESTNET,
  mainnet: Networks.PUBLIC,
  public: Networks.PUBLIC,
  futurenet: Networks.FUTURENET,
}

/** Aliases accepted by `--network`, in the order shown in help and error text. */
export const ACCEPTED_NETWORK_ALIASES: readonly string[] = Object.keys(NETWORK_ALIASES)

const PASSPHRASE_EXAMPLE = 'Test SDF Network ; September 2015'

/**
 * Returns true when a value has the shape of a Stellar network passphrase:
 * non-empty text on both sides of a `;` separator.
 */
export function isNetworkPassphrase(value: string): boolean {
  const trimmed = value.trim()
  const separator = trimmed.indexOf(';')
  if (separator === -1) return false
  return trimmed.slice(0, separator).trim().length > 0 && trimmed.slice(separator + 1).trim().length > 0
}

/**
 * Resolves a `--network` value to a Stellar network passphrase.
 *
 * `testnet`, `mainnet` (or `public`) and `futurenet` map to the
 * `@stellar/stellar-sdk` `Networks.*` passphrases, matched case-insensitively
 * and ignoring surrounding whitespace. A full custom passphrase (text on both
 * sides of `;`) is returned unchanged. Any other value throws a usage error.
 */
export function resolveNetwork(value: string): string {
  const trimmed = value.trim()
  const alias = NETWORK_ALIASES[trimmed.toLowerCase()]
  if (alias !== undefined) return alias
  if (isNetworkPassphrase(trimmed)) return value
  throw new CliUsageError(
    `invalid --network value ${JSON.stringify(value)}; expected one of ${ACCEPTED_NETWORK_ALIASES.join(', ')}, or a full network passphrase such as ${JSON.stringify(PASSPHRASE_EXAMPLE)}`,
  )
}
