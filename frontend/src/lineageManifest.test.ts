import { describe, expect, it } from 'vitest'
import {
  createTransformationManifest,
  MAX_LINEAGE_FANOUT,
  serializeTransformationManifest,
  type TransformationManifestInput,
} from './lineageManifest'

const VALID_ACTOR = 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF'

function validInput(overrides: Partial<TransformationManifestInput> = {}): TransformationManifestInput {
  return {
    parentProofIds: ['a'.repeat(64), 'b'.repeat(64)],
    operationType: 'crop',
    parametersDigest: 'c'.repeat(64),
    toolIdentity: 'harpocrates-studio',
    toolVersion: '1.2.3',
    outputDigest: 'd'.repeat(64),
    network: 'testnet',
    actorAddress: VALID_ACTOR,
    ...overrides,
  }
}

describe('createTransformationManifest', () => {
  it('creates a canonical manifest with deterministic serialization', () => {
    const manifest = createTransformationManifest(validInput())

    expect(manifest.protocol).toBe('harpocrates')
    expect(manifest.version).toBe(2)
    expect(manifest.parentProofIds).toEqual(['a'.repeat(64), 'b'.repeat(64)])
    expect(serializeTransformationManifest(manifest)).toContain('"operationType":"crop"')
  })

  it('rejects unsupported operation types', () => {
    expect(() => createTransformationManifest(validInput({ operationType: 'unknown' as never })))
      .toThrow('Unsupported lineage operation')
  })

  it('trims whitespace and lowercases digests and parent ids', () => {
    const manifest = createTransformationManifest(validInput({
      parentProofIds: [`  ${'A'.repeat(64)} `],
      parametersDigest: ` ${'C'.repeat(64)}  `,
      outputDigest: `${'D'.repeat(64)}\n`,
      actorAddress: `  ${VALID_ACTOR} `,
    }))

    expect(manifest.parentProofIds).toEqual(['a'.repeat(64)])
    expect(manifest.parametersDigest).toBe('c'.repeat(64))
    expect(manifest.outputDigest).toBe('d'.repeat(64))
    expect(manifest.actorAddress).toBe(VALID_ACTOR)
  })

  it('rejects empty, duplicate and out-of-bounds parent lists', () => {
    expect(() => createTransformationManifest(validInput({ parentProofIds: [] })))
      .toThrow('Invalid parentProofIds')
    expect(() => createTransformationManifest(validInput({
      parentProofIds: ['a'.repeat(64), 'A'.repeat(64)],
    }))).toThrow('Invalid parentProofIds')
    // Shared fan-out cap with backend/lineage.py and cli/src/verify-lineage.ts.
    expect(MAX_LINEAGE_FANOUT).toBe(4)
    const tooMany = Array.from({ length: MAX_LINEAGE_FANOUT + 1 }, (_, index) =>
      index.toString(16).padStart(64, '0'))
    expect(() => createTransformationManifest(validInput({ parentProofIds: tooMany })))
      .toThrow('Invalid parentProofIds')
    const atBound = tooMany.slice(0, MAX_LINEAGE_FANOUT)
    expect(createTransformationManifest(validInput({ parentProofIds: atBound })).parentProofIds)
      .toHaveLength(MAX_LINEAGE_FANOUT)
  })

  it('rejects malformed parent ids and digests, naming only the field', () => {
    for (const bad of ['', '   ', 'a'.repeat(63), 'a'.repeat(65), 'g'.repeat(64), `0x${'a'.repeat(62)}`]) {
      expect(() => createTransformationManifest(validInput({ parentProofIds: [bad] })))
        .toThrow('Invalid parentProofIds')
      expect(() => createTransformationManifest(validInput({ parametersDigest: bad })))
        .toThrow('Invalid parametersDigest')
      expect(() => createTransformationManifest(validInput({ outputDigest: bad })))
        .toThrow('Invalid outputDigest')
    }
  })

  it('rejects actor addresses that are not valid Stellar account addresses', () => {
    for (const bad of ['', 'GABC123', VALID_ACTOR.toLowerCase(), `${VALID_ACTOR.slice(0, -1)}A`, 'C'.concat('A'.repeat(55))]) {
      expect(() => createTransformationManifest(validInput({ actorAddress: bad })))
        .toThrow('Invalid actorAddress')
    }
  })
})
