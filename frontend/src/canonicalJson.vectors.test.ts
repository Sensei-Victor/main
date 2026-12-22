import { describe, it, expect } from 'vitest'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { createHash } from 'node:crypto'
import { canonicalJson } from './canonicalJson'
import { serializeManifest, type ProofManifest } from './proofManifest'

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
    '%s matches frontend manifest serializer and digest',
    (_name, vector) => {
      const serialized = serializeManifest(vector.input as ProofManifest)
      expect(canonicalJson(vector.input)).toBe(vector.canonical)
      expect(serialized).toBe(vector.canonical)
      expect(createHash('sha256').update(serialized).digest('hex')).toBe(
        vector.sha256,
      )
    },
  )

  it.each(fixture.rejectedNonFinite.map((case_) => [case_.name, case_] as const))(
    '%s rejects non-finite values in frontend serialization',
    (_name, case_) => {
      const input = withNonFinite(case_)
      expect(() => canonicalJson(input)).toThrow(/non-finite/)
      expect(() => serializeManifest(input as ProofManifest)).toThrow(/non-finite/)
    },
  )

  it('preserves nested selectiveDisclosure fields in canonical order', () => {
    const manifest = {
      protocol: 'harpocrates',
      version: 2,
      proofId: 'a'.repeat(64),
      tier: 'silent',
      network: 'test',
      contractId: 'C'.repeat(56),
      transactionRef: 'b'.repeat(64),
      videoHash: 'c'.repeat(64),
      metadataHash: 'd'.repeat(64),
      sourceHash: 'e'.repeat(64),
      timestamp: '2026-01-01T00:00:00.000Z',
      verifierScope: '0',
      epoch: 0,
      selectiveDisclosure: {
        schemaHash: 'aa'.repeat(32),
        publicInputs: 'bb'.repeat(32),
        predicateCommitment: 'cc'.repeat(32),
        circuitVersion: 1,
      },
    } satisfies ProofManifest

    const serialized = serializeManifest(manifest)
    const parsed = JSON.parse(serialized) as ProofManifest
    expect(parsed.selectiveDisclosure).toEqual(manifest.selectiveDisclosure)
    expect(serialized).toContain(
      '"selectiveDisclosure":{"circuitVersion":1,"predicateCommitment":"' +
        'cc'.repeat(32) +
        '","publicInputs":"' +
        'bb'.repeat(32) +
        '","schemaHash":"' +
        'aa'.repeat(32) +
        '"}',
    )
  })
})
