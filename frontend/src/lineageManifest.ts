import { StrKey } from '@stellar/stellar-sdk'

export type LineageOperation = 'crop' | 'transcode' | 'blur' | 'redact' | 'compose'

export type TransformationManifest = {
  protocol: 'harpocrates'
  version: number
  parentProofIds: string[]
  operationType: LineageOperation
  parametersDigest: string
  toolIdentity: string
  toolVersion: string
  outputDigest: string
  network: string
  actorAddress: string
}

export type TransformationManifestInput = {
  parentProofIds: string[]
  operationType: LineageOperation
  parametersDigest: string
  toolIdentity: string
  toolVersion: string
  outputDigest: string
  network: string
  actorAddress: string
}

const SUPPORTED_OPERATIONS = new Set<LineageOperation>(['crop', 'transcode', 'blur', 'redact', 'compose'])

/**
 * Lineage fan-out cap shared with the backend and CLI
 * (MAX_LINEAGE_FANOUT in backend/lineage.py and cli/src/verify-lineage.ts):
 * manifests above it are rejected there, so creation fails closed here.
 */
export const MAX_LINEAGE_FANOUT = 4

/** A 32-byte value encoded as hex: exactly 64 hex characters. */
const HEX_32_BYTES = /^[0-9a-fA-F]{64}$/

/**
 * Normalize a 32-byte hex field: trim surrounding whitespace and lowercase
 * for canonical serialization. Errors name the field only, never the value,
 * so malformed input cannot leak into logs or rendered messages.
 */
function normalizeDigest(field: string, value: string): string {
  const trimmed = typeof value === 'string' ? value.trim() : ''
  if (!HEX_32_BYTES.test(trimmed)) {
    throw new Error(`Invalid ${field}`)
  }
  return trimmed.toLowerCase()
}

function normalizeParentProofIds(parentProofIds: string[]): string[] {
  if (!Array.isArray(parentProofIds) || parentProofIds.length === 0 || parentProofIds.length > MAX_LINEAGE_FANOUT) {
    throw new Error('Invalid parentProofIds')
  }
  const normalized = parentProofIds.map((parentProofId) => normalizeDigest('parentProofIds', parentProofId))
  if (new Set(normalized).size !== normalized.length) {
    throw new Error('Invalid parentProofIds')
  }
  return normalized
}

function normalizeActorAddress(actorAddress: string): string {
  const trimmed = typeof actorAddress === 'string' ? actorAddress.trim() : ''
  if (!StrKey.isValidEd25519PublicKey(trimmed)) {
    throw new Error('Invalid actorAddress')
  }
  return trimmed
}

export function createTransformationManifest(input: TransformationManifestInput): TransformationManifest {
  if (!SUPPORTED_OPERATIONS.has(input.operationType)) {
    throw new Error('Unsupported lineage operation')
  }

  // Validate and normalize every identifier before constructing the
  // manifest, so a malformed lineage reference fails closed here instead
  // of being serialized into a proof other parties must reject later.
  const parentProofIds = normalizeParentProofIds(input.parentProofIds)
  const parametersDigest = normalizeDigest('parametersDigest', input.parametersDigest)
  const outputDigest = normalizeDigest('outputDigest', input.outputDigest)
  const actorAddress = normalizeActorAddress(input.actorAddress)

  return {
    protocol: 'harpocrates',
    version: 2,
    parentProofIds,
    operationType: input.operationType,
    parametersDigest,
    toolIdentity: input.toolIdentity,
    toolVersion: input.toolVersion,
    outputDigest,
    network: input.network,
    actorAddress,
  }
}

export function serializeTransformationManifest(manifest: TransformationManifest): string {
  return JSON.stringify(manifest, Object.keys(manifest).sort())
}
