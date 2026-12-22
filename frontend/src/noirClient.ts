import { UltraHonkBackend } from '@aztec/bb.js'
import { Noir } from '@noir-lang/noir_js'
import type { CompiledCircuit } from '@noir-lang/types'
import { assertArtifactPair, assertProofOutput, CircuitInputError, prepareSilentWitnessInputs, PUBLIC_FRAMES } from './circuitInputSchema'
import type { SilentWitnessInput } from './circuitInputSchema'
import {
  assertProofWorkerMemoryBudget,
  byteLengthOfProofWorkerValue,
  readBoundedCircuitArtifact,
} from './proofWorkerMemory'

import {
  encodeFieldToBytes32Hex,
  encodePublicInputs,
  EXPECTED_CIRCUIT_VERSION,
  MAX_AGGREGATION_SIZE,
} from './verifierInputs'

const AGGREGATED_PUBLIC_INPUT_BYTES = 32 + (MAX_AGGREGATION_SIZE * 128)

export type SilentWitnessProof = {
  credentialRoot: string
  nullifier: string
  /** 32-byte hex domain tag, present only when the circuit exposes one. */
  domainTag?: string
  proof: string
  /** Hex-encoded public frame: four published-browser, five unscoped, or eight scoped fields. */
  publicInputs: string
  proofBytes: number
  publicInputBytes: number
}

export type AggregatedProof = {
  protocol: string
  version: number
  type: string
  batchId: string
  batchSize: number
  maxBatchSize: number
  videoHashes: string[]
  proof: string
  publicInputs: string
  proofBytes: number
  publicInputBytes: number
}

type GenerateAggregatedProofInput = {
  videoHashes: string[]
  credentialSecret: string
  nullifierSecret: string
}

type LoadedCircuit = {
  circuit: CompiledCircuit
  rawBytes: number
}

const circuitPromises = new Map<string, Promise<LoadedCircuit>>()

/**
 * Generate a Silent Witness Noir/UltraHonk proof.
 *
 * The published browser helper computes (credential_root, nullifier). Newer
 * helper artifacts may also return a domain_tag that binds the proof to the
 * protocol and network. The browser never fabricates a missing domain tag.
 *
 * @param threadCount – number of WASM threads to use. When `crossOriginIsolated`
 *   is true the caller may pass `navigator.hardwareConcurrency`; otherwise pass 1
 *   (single-threaded fallback). Defaults to 1.
 */
export async function generateSilentWitnessProof(
  input: SilentWitnessInput,
  options?: { threadCount?: number },
): Promise<SilentWitnessProof> {
  const threadCount = options?.threadCount ?? 1
  const prepared = prepareSilentWitnessInputs(input)
  try {
    const [helperCircuit, mainCircuit] = await Promise.all([loadHelperCircuit(), loadMainCircuit()])
    const artifactBytes = helperCircuit.rawBytes + mainCircuit.rawBytes
    assertProofWorkerMemoryBudget({ artifactBytes })
    const frame = await assertArtifactPair(helperCircuit.circuit, mainCircuit.circuit)
    if (frame !== 'scoped_v2' && (prepared.verifier_scope !== '0' || prepared.epoch !== '0')) {
      throw new CircuitInputError('unsupported_input_schema')
    }

    const helperInputs = frame === 'scoped_v2' ? prepared : {
      credential_secret: prepared.credential_secret,
      nullifier_secret: prepared.nullifier_secret,
      video_hash_hi: prepared.video_hash_hi,
      video_hash_lo: prepared.video_hash_lo,
    }
    const helperResult = await new Noir(helperCircuit.circuit).execute(helperInputs)
    const returned = helperResult.returnValue
    if (!Array.isArray(returned) || returned.length !== (frame === 'browser_v1' ? 2 : 3)) {
      throw new CircuitInputError('invalid_proof_output')
    }
    const [credentialRoot, nullifier, domainTag] = returned as string[]
    // Only the scoped_v2 frame exposes circuit_version as a public input (#584).
    const circuitVersion = frame === 'scoped_v2' ? String(EXPECTED_CIRCUIT_VERSION) : null
    const { witness } = await new Noir(mainCircuit.circuit).execute({
      ...helperInputs,
      credential_root: credentialRoot,
      nullifier,
      ...(domainTag === undefined ? {} : { domain_tag: domainTag }),
      ...(circuitVersion === null ? {} : { circuit_version: circuitVersion }),
    })
    const witnessBytes = byteLengthOfProofWorkerValue(witness)
    assertProofWorkerMemoryBudget({ artifactBytes, witnessBytes })

    const backend = new UltraHonkBackend(mainCircuit.circuit.bytecode, { threads: threadCount })
    try {
      const proofData = await backend.generateProof(witness, { keccak: true })
      assertProofOutput(proofData.proof.length, proofData.publicInputs, {
        video_hash_hi: prepared.video_hash_hi,
        video_hash_lo: prepared.video_hash_lo,
        credential_root: credentialRoot,
        nullifier,
        verifier_scope: prepared.verifier_scope,
        epoch: prepared.epoch,
        ...(domainTag === undefined ? {} : { domain_tag: domainTag }),
        ...(circuitVersion === null ? {} : { circuit_version: circuitVersion }),
      }, frame)
      const publicInputHex = encodePublicInputs(proofData.publicInputs, PUBLIC_FRAMES[frame])
      assertProofWorkerMemoryBudget({
        artifactBytes,
        witnessBytes,
        proofBytes: proofData.proof.length,
        publicInputBytes: publicInputHex.length / 2,
      })
      return {
        credentialRoot: encodeFieldToBytes32Hex(credentialRoot, 'credential_root'),
        nullifier: encodeFieldToBytes32Hex(nullifier, 'nullifier'),
        ...(domainTag === undefined ? {} : { domainTag: encodeFieldToBytes32Hex(domainTag, 'domain_tag') }),
        proof: bytesToHex(proofData.proof),
        publicInputs: publicInputHex,
        proofBytes: proofData.proof.length,
        publicInputBytes: publicInputHex.length / 2,
      }
    } finally {
      await backend.destroy()
    }
  } catch (error) {
    if (error instanceof CircuitInputError) throw error
    throw new CircuitInputError('proof_generation_failed')
  }
}

export async function generateAggregatedProof({
  videoHashes,
  credentialSecret,
  nullifierSecret,
}: GenerateAggregatedProofInput): Promise<AggregatedProof> {
  if (!Array.isArray(videoHashes)) throw new CircuitInputError('invalid_input')
  const batchSize = videoHashes.length
  if (batchSize < 1 || batchSize > MAX_AGGREGATION_SIZE) {
    throw new CircuitInputError('invalid_input')
  }

  for (const vh of videoHashes) {
    prepareSilentWitnessInputs({ videoHash: vh, credentialSecret, nullifierSecret })
  }

  try {
    const [helperCircuit, aggCircuit] = await Promise.all([
      loadAggregatorHelperCircuit(),
      loadAggregatorCircuit(),
    ])
    const artifactBytes = helperCircuit.rawBytes + aggCircuit.rawBytes
    assertProofWorkerMemoryBudget({ artifactBytes })

    // Build helper circuit inputs
    const helperInputs: Record<string, string> = {
      credential_secret: credentialSecret,
      nullifier_secret: nullifierSecret,
    }
    for (let i = 0; i < MAX_AGGREGATION_SIZE; i++) {
      if (i < batchSize) {
        const vh = videoHashes[i]
        helperInputs[`video_hash_hi_${i}`] = BigInt(`0x${vh.slice(0, 32)}`).toString(10)
        helperInputs[`video_hash_lo_${i}`] = BigInt(`0x${vh.slice(32)}`).toString(10)
      } else {
        helperInputs[`video_hash_hi_${i}`] = '0'
        helperInputs[`video_hash_lo_${i}`] = '0'
      }
    }

    // Run helper circuit to derive batch public inputs
    const helperResult = await new Noir(helperCircuit.circuit).execute(helperInputs)
    const batchResults = helperResult.returnValue as [string, string][]

    // Build aggregator circuit inputs
    const aggInputs: Record<string, string> = {
      credential_secret: credentialSecret,
      nullifier_secret: nullifierSecret,
    }
    for (let i = 0; i < MAX_AGGREGATION_SIZE; i++) {
      const vh = i < batchSize ? videoHashes[i] : '0000000000000000000000000000000000000000000000000000000000000000'
      const credentialRoot = batchResults[i][0]
      const nullifier = batchResults[i][1]

      aggInputs[`video_hash_hi_${i}`] = BigInt(`0x${vh.slice(0, 32)}`).toString(10)
      aggInputs[`video_hash_lo_${i}`] = BigInt(`0x${vh.slice(32)}`).toString(10)
      aggInputs[`credential_root_${i}`] = credentialRoot
      aggInputs[`nullifier_${i}`] = nullifier
    }

    // Generate the aggregated UltraHonk proof
    const { witness } = await new Noir(aggCircuit.circuit).execute(aggInputs)
    const witnessBytes = byteLengthOfProofWorkerValue(witness)
    assertProofWorkerMemoryBudget({ artifactBytes, witnessBytes })

    const backend = new UltraHonkBackend(aggCircuit.circuit.bytecode)
    try {
      const proofData = await backend.generateProof(witness, { keccak: true })
      const proofHex = bytesToHex(proofData.proof)
      const publicInputHex = encodePublicInputs(proofData.publicInputs)
      assertProofWorkerMemoryBudget({
        artifactBytes,
        witnessBytes,
        proofBytes: proofData.proof.length,
        publicInputBytes: publicInputHex.length / 2,
        publicInputLimitBytes: AGGREGATED_PUBLIC_INPUT_BYTES,
      })

      // Generate deterministic batch ID from the video hashes
      const batchId = await sha256(videoHashes.join(':'))

      return {
        protocol: 'harpocrates',
        version: 1,
        type: 'aggregated_batch',
        batchId,
        batchSize,
        maxBatchSize: MAX_AGGREGATION_SIZE,
        videoHashes: videoHashes.map((vh) => vh.toLowerCase()),
        proof: proofHex,
        publicInputs: publicInputHex,
        proofBytes: proofData.proof.length,
        publicInputBytes: publicInputHex.length / 2,
      }
    } finally {
      await backend.destroy()
    }
  } catch (error) {
    if (error instanceof CircuitInputError) throw error
    throw new CircuitInputError('proof_generation_failed')
  }
}

function loadCachedCircuit(path: string): Promise<LoadedCircuit> {
  const existing = circuitPromises.get(path)
  if (existing) return existing
  const promise = loadCircuit(path).catch((error) => {
    if (circuitPromises.get(path) === promise) {
      circuitPromises.delete(path)
    }
    throw error
  })
  circuitPromises.set(path, promise)
  return promise
}

function loadHelperCircuit(): Promise<LoadedCircuit> {
  return loadCachedCircuit('/noir/silent_witness_helper.json')
}

function loadMainCircuit(): Promise<LoadedCircuit> {
  return loadCachedCircuit('/noir/silent_witness.json')
}

function loadAggregatorCircuit(): Promise<LoadedCircuit> {
  return loadCachedCircuit('/noir/silent_witness_aggregator.json')
}

function loadAggregatorHelperCircuit(): Promise<LoadedCircuit> {
  return loadCachedCircuit('/noir/silent_witness_aggregator_helper.json')
}

async function loadCircuit(path: string): Promise<LoadedCircuit> {
  const response = await fetch(path, { cache: 'no-store' })
  if (!response.ok) throw new CircuitInputError('circuit_load_failed')
  const { value, rawBytes } = await readBoundedCircuitArtifact<CompiledCircuit>(response, path)
  return { circuit: value, rawBytes }
}

function bytesToHex(bytes: Uint8Array) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')
}

async function sha256(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input)
  const hash = await crypto.subtle.digest('SHA-256', bytes)
  return bytesToHex(new Uint8Array(hash))
}
