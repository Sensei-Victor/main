import { describe, expect, it } from 'vitest'
import { Networks } from '@stellar/stellar-sdk'
import { CliUsageError } from '../src/args.js'
import {
  ACCEPTED_NETWORK_ALIASES,
  DEFAULT_NETWORK_PASSPHRASE,
  resolveNetwork,
} from '../src/network.js'

describe('resolveNetwork', () => {
  it.each([
    ['testnet', Networks.TESTNET],
    ['mainnet', Networks.PUBLIC],
    ['public', Networks.PUBLIC],
    ['futurenet', Networks.FUTURENET],
  ])('maps %s to its SDK passphrase', (alias, passphrase) => {
    expect(resolveNetwork(alias)).toBe(passphrase)
  })

  it.each(['TESTNET', 'Testnet', 'MainNet', 'PUBLIC', 'FutureNet', '  testnet  '])(
    'matches %j case-insensitively',
    (alias) => {
      expect(Object.values(Networks)).toContain(resolveNetwork(alias))
    },
  )

  it.each([
    Networks.TESTNET,
    Networks.PUBLIC,
    Networks.FUTURENET,
    'Standalone Network ; February 2017',
    'My Custom Network ; 2026',
    'Custom;Passphrase',
  ])('passes full passphrase %j through unchanged', (value) => {
    expect(resolveNetwork(value)).toBe(value)
  })

  it.each(['testnte', 'devnet', '', '   ', ';', 'No Separator', ' ; missing name', 'missing date ; '])(
    'rejects unrecognised value %j with a usage error',
    (value) => {
      expect(() => resolveNetwork(value)).toThrow(CliUsageError)
    },
  )

  it('lists the accepted aliases in the error message', () => {
    try {
      resolveNetwork('testnte')
      expect.unreachable('expected resolveNetwork to throw')
    } catch (err) {
      expect(err).toBeInstanceOf(CliUsageError)
      const message = (err as Error).message
      for (const alias of ACCEPTED_NETWORK_ALIASES) {
        expect(message).toContain(alias)
      }
      expect(message).toContain('testnte')
    }
  })

  it('defaults to testnet', () => {
    expect(DEFAULT_NETWORK_PASSPHRASE).toBe(Networks.TESTNET)
  })
})
