import { UltraHonkBackend } from '@aztec/bb.js'
import { Noir } from '@noir-lang/noir_js'
import type { CompiledCircuit } from '@noir-lang/types'
import {
  assertProofWorkerMemoryBudget,
  byteLengthOfProofWorkerValue,
  readBoundedCircuitArtifact,
} from './proofWorkerMemory'
import { encodeFieldToBytes32Hex } from './verifierInputs'
import { CircuitInputError } from './circuitInputSchema'
import browserArtifactManifest from '../../zk/browser.artifacts.manifest.json'

export const REDACTED_ANCESTRY_ARTIFACT_VERSION = 'redacted_ancestry/v1'
export const REDACTED_ANCESTRY_PUBLIC_FIELDS = [
  'parent_commitment',
  'derivative_digest',
  'parameters_digest',
  'operation_type',
  'ancestry_root',
  'nullifier',
  'depth',
  'domain_tag',
] as const

const WITNESS_FIELDS = [
  'parent_hash_hi',
  'parent_hash_lo',
  'parent_blinding',
  'mask_commitment',
  'redaction_seed',
  'credential_secret',
  'nullifier_secret',
] as const

export type RedactedAncestryWitness = Record<(typeof WITNESS_FIELDS)[number], string> & {
  depth: number
}

export type RedactedAncestryProof = {
  artifactVersion: typeof REDACTED_ANCESTRY_ARTIFACT_VERSION
  proof: string
  publicInputs: string
  proofBytes: number
  publicInputBytes: number
}

export type BrowserArtifactManifest = {
  artifacts?: ReadonlyArray<{ path: string }>
  skipped?: ReadonlyArray<string>
}

export type RedactedAncestryArtifactAvailability = {
  available: boolean
  status: 'available' | 'unsupported'
  unavailableArtifacts: string[]
}

const REDACTED_ANCESTRY_ARTIFACT_PATHS = [
  'frontend/public/noir/redacted_ancestry.json',
  'frontend/public/noir/redacted_ancestry_helper.json',
] as const

/**
 * Report whether the redacted ancestry artifacts are published, based on the
 * checked-in browser artifact manifest. Artifacts the manifest marks as
 * skipped (or does not list as published) are unavailable, and proving must
 * not request them over the network.
 */
export function getRedactedAncestryArtifactAvailability(
  manifest: BrowserArtifactManifest = browserArtifactManifest,
  requiredPaths: ReadonlyArray<string> = REDACTED_ANCESTRY_ARTIFACT_PATHS,
): RedactedAncestryArtifactAvailability {
  const published = new Set((manifest.artifacts ?? []).map((entry) => entry.path))
  const skipped = new Set(manifest.skipped ?? [])
  const unavailableArtifacts = requiredPaths.filter(
    (path) => skipped.has(path) || !published.has(path),
  )
  return {
    available: unavailableArtifacts.length === 0,
    status: unavailableArtifacts.length === 0 ? 'available' : 'unsupported',
    unavailableArtifacts,
  }
}

function assertRedactedAncestryArtifactsAvailable(
  manifest: BrowserArtifactManifest,
  requiredPaths?: ReadonlyArray<string>,
): void {
  if (!getRedactedAncestryArtifactAvailability(manifest, requiredPaths).available) {
    throw new CircuitInputError('artifact_unavailable')
  }
}

let helperPromise: Promise<{ circuit: CompiledCircuit; rawBytes: number }> | null = null
let mainPromise: Promise<{ circuit: CompiledCircuit; rawBytes: number }> | null = null

async function loadArtifact(path: string): Promise<{ circuit: CompiledCircuit; rawBytes: number }> {
  const response = await fetch(path, { cache: 'no-store' })
  if (!response.ok) throw new CircuitInputError('circuit_load_failed')
  const { value, rawBytes } = await readBoundedCircuitArtifact<CompiledCircuit>(response, path)
  return { circuit: value, rawBytes }
}

function loadHelper() {
  if (!helperPromise) {
    const promise = loadArtifact('/noir/redacted_ancestry_helper.json')
    helperPromise = promise
    void promise.catch(() => {
      if (helperPromise === promise) helperPromise = null
    })
  }
  return helperPromise
}

function loadMain() {
  if (!mainPromise) {
    const promise = loadArtifact('/noir/redacted_ancestry.json')
    mainPromise = promise
    void promise.catch(() => {
      if (mainPromise === promise) mainPromise = null
    })
  }
  return mainPromise
}

function validateWitness(input: RedactedAncestryWitness): Record<string, string> {
  if (!input || !Number.isInteger(input.depth) || input.depth < 1 || input.depth > 4) {
    throw new CircuitInputError('invalid_input')
  }
  const fields: Record<string, string> = { depth: String(input.depth) }
  for (const field of WITNESS_FIELDS) {
    const value = input[field]
    if (typeof value !== 'string' || !/^[0-9]{1,78}$/.test(value)) {
      throw new CircuitInputError('invalid_input')
    }
    try {
      fields[field] = encodeFieldToBytes32Hex(value, field)
        ? BigInt(value).toString(10)
        : '0'
    } catch {
      throw new CircuitInputError('invalid_input')
    }
  }
  return fields
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')
}

function encodePublicFrame(fields: string[]): string {
  if (fields.length !== REDACTED_ANCESTRY_PUBLIC_FIELDS.length) {
    throw new CircuitInputError('invalid_proof_output')
  }
  return fields
    .map((value, index) => encodeFieldToBytes32Hex(value, REDACTED_ANCESTRY_PUBLIC_FIELDS[index]))
    .join('')
}

/** Generate and locally verify an opt-in redacted ancestry proof. */
export async function generateRedactedAncestryProof(
  input: RedactedAncestryWitness,
  manifest: BrowserArtifactManifest = browserArtifactManifest,
): Promise<RedactedAncestryProof> {
  assertRedactedAncestryArtifactsAvailable(manifest)
  const witnessInputs = validateWitness(input)
  let backend: UltraHonkBackend | null = null
  try {
    const [helper, main] = await Promise.all([loadHelper(), loadMain()])
    const artifactBytes = helper.rawBytes + main.rawBytes
    assertProofWorkerMemoryBudget({ artifactBytes })

    const helperResult = await new Noir(helper.circuit).execute(witnessInputs)
    if (!Array.isArray(helperResult.returnValue) || helperResult.returnValue.length !== 7) {
      throw new CircuitInputError('invalid_proof_output')
    }
    const [parentCommitment, derivativeDigest, parametersDigest, ancestryRoot, nullifier, depth, domainTag] =
      helperResult.returnValue as string[]
    const mainInputs = {
      ...witnessInputs,
      parent_commitment: parentCommitment,
      derivative_digest: derivativeDigest,
      parameters_digest: parametersDigest,
      operation_type: '0x726564616374',
      ancestry_root: ancestryRoot,
      nullifier,
      depth,
      domain_tag: domainTag,
    }
    const { witness } = await new Noir(main.circuit).execute(mainInputs)
    const witnessBytes = byteLengthOfProofWorkerValue(witness)
    assertProofWorkerMemoryBudget({ artifactBytes, witnessBytes })

    backend = new UltraHonkBackend(main.circuit.bytecode)
    const proofData = await backend.generateProof(witness, { keccak: true })
    const publicInputs = encodePublicFrame(proofData.publicInputs)
    const expectedPublicInputs = encodePublicFrame([
      parentCommitment,
      derivativeDigest,
      parametersDigest,
      BigInt('0x726564616374').toString(10),
      ancestryRoot,
      nullifier,
      depth,
      domainTag,
    ])
    if (publicInputs !== expectedPublicInputs) throw new CircuitInputError('invalid_proof_output')
    const proof = bytesToHex(proofData.proof)
    const publicInputFields = proofData.publicInputs
    const locallyVerified = await backend.verifyProof({
      proof: proofData.proof,
      publicInputs: publicInputFields,
    }, { keccak: true })
    if (!locallyVerified) throw new CircuitInputError('proof_generation_failed')

    assertProofWorkerMemoryBudget({
      artifactBytes,
      witnessBytes,
      proofBytes: proofData.proof.length,
      publicInputBytes: publicInputs.length / 2,
    })
    return {
      artifactVersion: REDACTED_ANCESTRY_ARTIFACT_VERSION,
      proof,
      publicInputs,
      proofBytes: proofData.proof.length,
      publicInputBytes: publicInputs.length / 2,
    }
  } catch (error) {
    if (error instanceof CircuitInputError) throw error
    throw new CircuitInputError('proof_generation_failed')
  } finally {
    await backend?.destroy()
  }
}

/** Verify a published ancestry proof locally using the pinned browser artifact. */
export async function verifyRedactedAncestryProof(
  proof: RedactedAncestryProof,
  manifest: BrowserArtifactManifest = browserArtifactManifest,
): Promise<boolean> {
  if (
    proof?.artifactVersion !== REDACTED_ANCESTRY_ARTIFACT_VERSION ||
    !/^(?:[0-9a-f]{2})+$/i.test(proof.proof) ||
    proof.publicInputs.length !== REDACTED_ANCESTRY_PUBLIC_FIELDS.length * 64 ||
    !/^[0-9a-f]+$/i.test(proof.publicInputs)
  ) {
    throw new CircuitInputError('invalid_input')
  }
  assertRedactedAncestryArtifactsAvailable(manifest, [REDACTED_ANCESTRY_ARTIFACT_PATHS[0]])
  const { circuit } = await loadMain()
  const fields = Array.from({ length: REDACTED_ANCESTRY_PUBLIC_FIELDS.length }, (_, index) => {
    const hex = proof.publicInputs.slice(index * 64, (index + 1) * 64)
    const decimal = BigInt(`0x${hex}`).toString(10)
    if (encodeFieldToBytes32Hex(decimal, REDACTED_ANCESTRY_PUBLIC_FIELDS[index]) !== hex.toLowerCase()) {
      throw new CircuitInputError('invalid_input')
    }
    return decimal
  })
  const backend = new UltraHonkBackend(circuit.bytecode)
  try {
    return await backend.verifyProof({
      proof: Uint8Array.from(proof.proof.match(/.{2}/g) ?? [], (byte) => Number.parseInt(byte, 16)),
      publicInputs: fields,
    }, { keccak: true })
  } finally {
    await backend.destroy()
  }
}
