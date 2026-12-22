/**
 * Stellar encoding helpers: hex validation and Soroban byte conversion (#1746).
 */
import { scValToNative } from '@stellar/stellar-sdk'
import { describe, expect, it } from 'vitest'

import { asHex32, asHexBytes, bytesToHex, scBytes, scBytes32 } from './stellarEncoding'

const HEX32 = '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff'

describe('asHex32', () => {
  it('accepts a 64-character hex string', () => {
    expect(asHex32(HEX32)).toBe(HEX32)
  })

  it('lower-cases mixed-case input', () => {
    expect(asHex32(`AbCdEf${HEX32.slice(6).toUpperCase()}`)).toBe(`abcdef${HEX32.slice(6)}`)
  })

  it.each([
    ['63 characters', HEX32.slice(0, 63)],
    ['65 characters', `${HEX32}0`],
    ['an empty string', ''],
    ['a non-hex character', `g${HEX32.slice(1)}`],
    ['a 0x prefix', `0x${HEX32.slice(2)}`],
    ['surrounding whitespace', ` ${HEX32.slice(1)}`],
  ])('rejects %s', (_case, value) => {
    expect(() => asHex32(value)).toThrow('value must be a 32-byte hex string.')
  })

  it('names a custom label in the error', () => {
    expect(() => asHex32('abc', 'commitment')).toThrow('commitment must be a 32-byte hex string.')
  })
})

describe('asHexBytes', () => {
  it('accepts even-length hex, including the empty string', () => {
    expect(asHexBytes('')).toBe('')
    expect(asHexBytes('00ff')).toBe('00ff')
  })

  it('lower-cases mixed-case input', () => {
    expect(asHexBytes('DeAdBeEf')).toBe('deadbeef')
  })

  it.each([
    ['odd length', 'abc'],
    ['a single nibble', 'f'],
    ['a non-hex character', 'zz'],
    ['a 0x prefix', '0x00'],
    ['inner whitespace', 'ab cd'],
  ])('rejects %s', (_case, value) => {
    expect(() => asHexBytes(value)).toThrow('value must be an even-length hex byte string.')
  })

  it('names a custom label in the error', () => {
    expect(() => asHexBytes('abc', 'payload')).toThrow('payload must be an even-length hex byte string.')
  })
})

describe('bytesToHex', () => {
  it('encodes bytes as zero-padded lower-case hex', () => {
    expect(bytesToHex(new Uint8Array([0, 1, 15, 16, 171, 255]))).toBe('00010f10abff')
  })

  it('accepts plain array-likes and returns an empty string for no bytes', () => {
    expect(bytesToHex([222, 173, 190, 239])).toBe('deadbeef')
    expect(bytesToHex(new Uint8Array())).toBe('')
  })
})

describe('Soroban round trips', () => {
  it('scBytes32 returns the original 32 bytes through scValToNative', () => {
    const scVal = scBytes32(asHex32(HEX32.toUpperCase()))
    expect(scVal.type).toBe('scvBytes')
    const native = scValToNative(scVal) as Uint8Array
    expect(native).toHaveLength(32)
    expect(bytesToHex(native)).toBe(HEX32)
  })

  it.each(['', '00', 'deadbeef', `${HEX32}ff`])('scBytes round-trips %j', (hex) => {
    const scVal = scBytes(asHexBytes(hex))
    expect(scVal.type).toBe('scvBytes')
    const native = scValToNative(scVal) as Uint8Array
    expect(native).toHaveLength(hex.length / 2)
    expect(bytesToHex(native)).toBe(hex)
  })
})
