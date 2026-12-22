import { describe, expect, it } from 'vitest'
import {
  TIMESTAMP_SOURCE_CLAIMED,
  TIMESTAMP_SOURCE_RFC3161,
  TIMESTAMP_SOURCE_STELLAR,
  decodeTimestampSources,
} from './timeAttestation'

const NONE = { stellar: false, claimed: false, rfc3161: false }

describe('timestamp source bit layout', () => {
  it('matches contracts/TIMESTAMP_CLAIMS.md', () => {
    expect(TIMESTAMP_SOURCE_CLAIMED).toBe(0x01)
    expect(TIMESTAMP_SOURCE_STELLAR).toBe(0x02)
    expect(TIMESTAMP_SOURCE_RFC3161).toBe(0x04)
  })
})

describe('decodeTimestampSources', () => {
  // The mask table from contracts/TIMESTAMP_CLAIMS.md, row by row.
  it.each([
    [0x00, false, false, false],
    [0x01, false, true, false],
    [0x02, true, false, false],
    [0x03, true, true, false],
    [0x04, false, false, true],
    [0x05, false, true, true],
    [0x06, true, false, true],
    [0x07, true, true, true],
  ])('decodes mask %#x', (mask, stellar, claimed, rfc3161) => {
    expect(decodeTimestampSources(mask)).toEqual({ stellar, claimed, rfc3161 })
  })

  it('maps each documented bit to exactly one flag', () => {
    expect(decodeTimestampSources(TIMESTAMP_SOURCE_CLAIMED)).toEqual({ ...NONE, claimed: true })
    expect(decodeTimestampSources(TIMESTAMP_SOURCE_STELLAR)).toEqual({ ...NONE, stellar: true })
    expect(decodeTimestampSources(TIMESTAMP_SOURCE_RFC3161)).toEqual({ ...NONE, rfc3161: true })
  })

  it.each([
    [0x08, NONE],
    [0x80, NONE],
    [0x0a, { ...NONE, stellar: true }],
    [0xff, { stellar: true, claimed: true, rfc3161: true }],
    [0x8000_0001, { ...NONE, claimed: true }],
    [0xffff_ffff, { stellar: true, claimed: true, rfc3161: true }],
  ])('ignores unknown high bits in %#x', (mask, expected) => {
    expect(decodeTimestampSources(mask)).toEqual(expected)
  })

  it.each([-1, -0x07, -Number.MAX_SAFE_INTEGER])('treats negative %d as invalid', (value) => {
    expect(decodeTimestampSources(value)).toEqual(NONE)
  })

  it.each([NaN, Infinity, -Infinity])('treats non-finite %d as invalid', (value) => {
    expect(decodeTimestampSources(value)).toEqual(NONE)
  })

  it.each([3.7, 0.5, 1.0000001, 7.9, 2.5e-10, -0.5])(
    'treats non-integer %d as invalid instead of truncating',
    (value) => {
      expect(decodeTimestampSources(value)).toEqual(NONE)
    },
  )

  it('decodes 3.7 differently from 3 (no truncation)', () => {
    expect(decodeTimestampSources(3)).toEqual({ stellar: true, claimed: true, rfc3161: false })
    expect(decodeTimestampSources(3.7)).toEqual(NONE)
  })

  it('accepts integral floats such as 3.0 and -0', () => {
    expect(decodeTimestampSources(3.0)).toEqual({ stellar: true, claimed: true, rfc3161: false })
    expect(decodeTimestampSources(-0)).toEqual(NONE)
  })

  it.each([['3'], [null], [undefined], [{}], [true]])(
    'treats non-number %j as invalid',
    (value) => {
      expect(decodeTimestampSources(value as unknown as number)).toEqual(NONE)
    },
  )

  it('always returns a fresh object with the same three keys', () => {
    const a = decodeTimestampSources(0x07)
    const b = decodeTimestampSources(0x07)
    expect(a).not.toBe(b)
    expect(Object.keys(a).sort()).toEqual(['claimed', 'rfc3161', 'stellar'])
    expect(Object.keys(decodeTimestampSources(NaN)).sort()).toEqual([
      'claimed',
      'rfc3161',
      'stellar',
    ])
  })
})
