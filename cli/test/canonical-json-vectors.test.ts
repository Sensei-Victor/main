import { describe, it, expect } from 'vitest'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { createHash } from 'node:crypto'
import { canonicalHash, canonicalJson, sha256 } from '../src/hashing.js'
import { canonicalMetadataHash, type HarpocratesMetadata } from '../src/metadata.js'
import { serializeManifest, type ProofManifest } from '../src/manifest.js'

type Vector = {
  name: string
  input: Record<string, unknown>
  canonical: string
  sha256: string
}

type RejectedNonFinite = {
  name: string
  input: Record<string, unknown>
  path: (string | number)[]
  value: 'NaN' | 'Infinity' | '-Infinity'
}

type Fixture = {
  vectors: Vector[]
  rejectedNonFinite: RejectedNonFinite[]
}

const fixture = JSON.parse(
  readFileSync(
    resolve(process.cwd(), '../devx/fixtures/canonical-json/vectors.json'),
    'utf8',
  ),
) as Fixture

function setPath(target: unknown, path: (string | number)[], value: number): unknown {
  const [key, ...rest] = path
  if (rest.length === 0) {
    if (Array.isArray(target)) {
      target[key as number] = value
    } else {
      const record = target as Record<string, unknown>
      record[key as string] = value
    }
    return target
  }
  const child = Array.isArray(target)
    ? target[key as number]
    : (target as Record<string, unknown>)[key as string]
  const updated = setPath(child, rest, value)
  if (Array.isArray(target)) {
    target[key as number] = updated
  } else {
    const record = target as Record<string, unknown>
    record[key as string] = updated
  }
  return target
}

function withNonFinite(case_: RejectedNonFinite): Record<string, unknown> {
  const value =
    case_.value === 'NaN'
      ? Number.NaN
      : case_.value === 'Infinity'
        ? Number.POSITIVE_INFINITY
        : Number.NEGATIVE_INFINITY
  return setPath(structuredClone(case_.input), case_.path, value) as Record<
    string,
    unknown
  >
}

describe('shared canonical JSON vectors', () => {
  it.each(fixture.vectors.map((vector) => [vector.name, vector] as const))(
    '%s matches CLI hashing, metadata and manifest serializers',
    (_name, vector) => {
      expect(canonicalJson(vector.input)).toBe(vector.canonical)
      expect(canonicalHash(vector.input)).toBe(vector.sha256)
      expect(sha256(vector.canonical)).toBe(vector.sha256)
      expect(canonicalMetadataHash(vector.input as HarpocratesMetadata)).toBe(
        vector.sha256,
      )
      expect(serializeManifest(vector.input as ProofManifest)).toBe(vector.canonical)
      expect(
        createHash('sha256')
          .update(serializeManifest(vector.input as ProofManifest))
          .digest('hex'),
      ).toBe(vector.sha256)
    },
  )

  it.each(fixture.rejectedNonFinite.map((case_) => [case_.name, case_] as const))(
    '%s rejects non-finite values across CLI helpers',
    (_name, case_) => {
      const input = withNonFinite(case_)
      expect(() => canonicalJson(input)).toThrow(/non-finite/)
      expect(() => canonicalHash(input)).toThrow(/non-finite/)
      expect(() => canonicalMetadataHash(input as HarpocratesMetadata)).toThrow(
        /non-finite/,
      )
      expect(() => serializeManifest(input as ProofManifest)).toThrow(/non-finite/)
    },
  )
})
