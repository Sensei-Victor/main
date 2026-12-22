import { describe, expect, it } from 'vitest'
import {
  BatchCheckpointError,
  type BatchItemResult,
  type BatchPreflightReport,
  type BatchVerificationCheckpoint,
} from './batchVerifier'
import {
  BatchExportConflictError,
  detectConflictingStatements,
  DEFAULT_MAX_ARCHIVE_FILENAME_LENGTH,
  boundArchiveFilename,
  buildBatchArchiveEntries,
  exportBatchArchiveManifest,
  BATCH_COMPARISON_PROTOCOL,
  BATCH_COMPARISON_VERSION,
  BATCH_REPORT_PROTOCOL,
  BATCH_REPORT_VERSION,
  compareBatchManifests,
  deriveStatementIdentity,
  EXPORT_PRIVACY_PROFILES,
  OWNER_ONLY_EXPORT_FIELDS,
  PUBLIC_EXPORT_FIELDS,
  assertValidExportPrivacyProfile,
  exportBatchCSV,
  exportBatchCheckpoint,
  exportBatchComparisonJSON,
  exportBatchJSON,
  exportPreflightReportCSV,
  exportPreflightReportJSON,
  exportReceiptCollection,
  parseBatchCheckpoint,
  parseBatchResultManifest,
  sanitizeBatchResults,
  validateBatchExportResults,
  type BatchArchiveManifest,
  type BatchResultManifest,
  type CleanBatchReportItem,
  type ExportPrivacyProfile,
} from './batchExport'

function makeItem(overrides: Partial<BatchItemResult> & { id: string; fileName: string }): BatchItemResult {
  const { id, fileName, ...rest } = overrides
  return {
    id,
    file: new File(['synthetic media'], fileName, { type: 'video/mp4' }),
    fileName,
    fileSizeBytes: 1024,
    status: 'confirmed',
    videoHash: '1111222233334444555566667777888811112222333344445555666677778888',
    metadataHash: 'aaaa222233334444555566667777888811112222333344445555666677778888',
    sourceHash: '1111222233334444555566667777888811112222333344445555666677778888',
    tier: 'silent',
    chainStatus: 'Active',
    message: 'Confirmed evidence',
    events: [],
    chainProof: null,
    duplicateOf: null,
    manifest: null,
    durationMs: 120,
    failureReason: null,
    ...rest,
  }
}

function makeReportItem(overrides: Partial<CleanBatchReportItem> = {}): CleanBatchReportItem {
  return {
    fileName: 'evidence.mp4',
    fileSizeBytes: 1024,
    status: 'confirmed',
    videoHash: '1111222233334444555566667777888811112222333344445555666677778888',
    metadataHash: 'aaaa222233334444555566667777888811112222333344445555666677778888',
    sourceHash: '1111222233334444555566667777888811112222333344445555666677778888',
    tier: 'silent',
    chainStatus: 'Active',
    message: 'Confirmed evidence',
    duplicateOf: null,
    failureReason: null,
    durationMs: 120,
    ...overrides,
  }
}

function makeManifest(
  results: CleanBatchReportItem[],
  exportedAt = '2026-11-19T00:00:00.000Z',
): BatchResultManifest {
  return {
    protocol: BATCH_REPORT_PROTOCOL,
    version: BATCH_REPORT_VERSION,
    exportedAt,
    totalCount: results.length,
    results,
  }
}

describe('batchExport', () => {
  const mockItems: BatchItemResult[] = [
    {
      id: 'item-1',
      file: new File(['media bytes'], 'evidence1.mp4', { type: 'video/mp4' }),
      fileName: 'evidence1.mp4',
      fileSizeBytes: 1024,
      status: 'confirmed',
      videoHash: '1111222233334444555566667777888811112222333344445555666677778888',
      metadataHash: 'aaaa222233334444555566667777888811112222333344445555666677778888',
      sourceHash: '1111222233334444555566667777888811112222333344445555666677778888',
      tier: 'silent',
      chainStatus: 'Active',
      message: 'Confirmed evidence',
      events: [],
      chainProof: null,
      duplicateOf: null,
      manifest: null,
      durationMs: 120,
      failureReason: null,
      issuerNote: 'PRIVATE-ISSUER-NOTE-WHISTLEBLOWER-77',
    },
    {
      id: 'item-2',
      file: new File(['oversized media'], 'large.mp4', { type: 'video/mp4' }),
      fileName: 'large.mp4',
      fileSizeBytes: 200000000,
      status: 'oversized',
      videoHash: null,
      metadataHash: null,
      sourceHash: null,
      tier: null,
      chainStatus: null,
      message: 'File exceeds size limit',
      events: [],
      chainProof: null,
      duplicateOf: 'evidence1.mp4',
      manifest: null,
      durationMs: 5,
      failureReason: 'Total batch memory limit exceeded by queueing large.mp4.',
      issuerNote: 'INTERNAL-REVIEW-ONLY',
    },
  ]

  it('sanitizeBatchResults strips raw File handles and media buffers', () => {
    const sanitized = sanitizeBatchResults(mockItems)
    expect(sanitized).toHaveLength(2)
    expect(sanitized[0].sourceItemId).toBe('item-1')
    expect(sanitized[0].fileName).toBe('evidence1.mp4')
    expect(sanitized[0].archiveFileName).toBe('evidence1.mp4')
    expect((sanitized[0] as Record<string, unknown>).file).toBeUndefined()
  })

  it('exportBatchJSON produces valid privacy-safe JSON', () => {
    const jsonStr = exportBatchJSON(mockItems)
    const parsed = JSON.parse(jsonStr) as Record<string, unknown>
    expect(parsed.protocol).toBe('harpocrates-batch-report')
    expect(parsed.privacyProfile).toBe('owner-only')
    expect(parsed.totalCount).toBe(2)
    expect(jsonStr).not.toContain('media bytes')
  })

  it('exportBatchCSV produces properly formatted CSV with headers', () => {
    const csvStr = exportBatchCSV(mockItems)
    expect(csvStr).toContain('File Name,Size (Bytes),Status,Video Hash')
    expect(csvStr).toContain('evidence1.mp4,1024,confirmed')
    expect(csvStr).toContain('large.mp4,200000000,oversized')
    expect(csvStr).toContain('PRIVATE-ISSUER-NOTE-WHISTLEBLOWER-77')
  })

  it('exportReceiptCollection exports valid manifest collections', () => {
    const collectionJson = exportReceiptCollection(mockItems)
    const parsed = JSON.parse(collectionJson) as Record<string, unknown>
    expect(parsed.protocol).toBe('harpocrates-receipt-collection')
    expect(parsed.totalItems).toBe(1)
  })

  it('rejects batch exports when two rows share a videoHash with conflicting outcomes', () => {
    const conflicting: BatchItemResult[] = [
      mockItems[0],
      {
        ...mockItems[0],
        id: 'item-conflict',
        fileName: 'evidence1-tampered.mp4',
        status: 'revoked',
        chainStatus: 'Revoked',
      },
    ]

    expect(() => exportBatchJSON(conflicting)).toThrow(BatchExportConflictError)
    expect(() => exportBatchCSV(conflicting)).toThrow(BatchExportConflictError)
    expect(() => exportReceiptCollection(conflicting)).toThrow(BatchExportConflictError)

    const conflicts = detectConflictingStatements(conflicting)
    expect(conflicts).toHaveLength(2)
    expect(conflicts[0].identifierType).toBe('videoHash')
    expect(conflicts[0].firstFileName).toBe('evidence1.mp4')
    expect(conflicts[0].conflictingFileName).toBe('evidence1-tampered.mp4')
    expect(conflicts[0].reason).toContain('status (confirmed vs revoked)')
  })

  it('rejects conflicting manifest proofId rows', () => {
    const conflictingManifests: BatchItemResult[] = [
      {
        ...mockItems[0],
        id: 'm-1',
        videoHash: 'aaaa',
        metadataHash: 'bbbb',
        manifest: {
          protocol: 'harpocrates',
          version: 1,
          proofId: 'shared-proof-id',
          tier: 'silent',
          network: 'testnet',
          contractId: 'C1',
          transactionRef: 'tx1',
          videoHash: 'aaaa',
          metadataHash: 'bbbb',
          sourceHash: 'aaaa',
          timestamp: '2026-01-01T00:00:00.000Z',
          verifierScope: '0',
          epoch: 0,
        },
      },
      {
        ...mockItems[0],
        id: 'm-2',
        fileName: 'evidence2.mp4',
        videoHash: 'cccc',
        metadataHash: 'dddd',
        manifest: {
          protocol: 'harpocrates',
          version: 1,
          proofId: 'shared-proof-id',
          tier: 'seal',
          network: 'testnet',
          contractId: 'C1',
          transactionRef: 'tx2',
          videoHash: 'cccc',
          metadataHash: 'dddd',
          sourceHash: 'cccc',
          timestamp: '2026-01-01T00:00:00.000Z',
          verifierScope: '0',
          epoch: 0,
        },
      },
    ]

    expect(() => exportReceiptCollection(conflictingManifests)).toThrow(BatchExportConflictError)
  })

  it('preserves valid unique results and expected duplicate-status rows', () => {
    const withDuplicate: BatchItemResult[] = [
      ...mockItems,
      {
        ...mockItems[0],
        id: 'item-dup',
        fileName: 'evidence1-copy.mp4',
        status: 'duplicate',
        metadataHash: null,
        tier: null,
        chainStatus: null,
        duplicateOf: 'evidence1.mp4',
      },
    ]

    expect(validateBatchExportResults(withDuplicate)).toHaveLength(3)
    expect(() => exportBatchJSON(withDuplicate)).not.toThrow()
    expect(() => exportBatchCSV(withDuplicate)).not.toThrow()
    expect(() => exportReceiptCollection(withDuplicate)).not.toThrow()
  })

  it('exportBatchCSV neutralizes spreadsheet formula prefixes while preserving digests and numeric fields', () => {
    const formulaItems: BatchItemResult[] = [
      {
        ...mockItems[0],
        fileName: '=HYPERLINK("http://evil.example","click")',
        message: '+cmd|"/C calc"!A0',
        duplicateOf: '-1+1',
        failureReason: '@SUM(1,2)',
      },
      {
        ...mockItems[0],
        id: 'item-tab-cr',
        fileName: '\t=1+1',
        message: '\r=2+2',
      },
    ]

    const csvStr = exportBatchCSV(formulaItems)
    const lines = csvStr.split('\n')
    expect(lines).toHaveLength(3)

    // Formula prefixes are neutralized with a leading apostrophe
    expect(lines[1]).toContain('"\'=HYPERLINK(""http://evil.example"",""click"")"')
    expect(lines[1]).toContain('"\'+cmd|""/C calc""!A0"')
    expect(lines[1]).toContain('\'-1+1')
    expect(lines[1]).toContain('"\'@SUM(1,2)"')

    // Tab and CR prefixes are neutralized
    expect(lines[2]).toContain("'\t=1+1")
    expect(lines[2]).toContain('"\'\r=2+2"')

    // Exact digest and numeric fields remain unescaped
    expect(lines[1]).toContain(',1024,confirmed,1111222233334444555566667777888811112222333344445555666677778888,')
    expect(lines[1]).toContain(',120')

    // Machine-readable JSON export preserves raw unescaped values
    const jsonStr = exportBatchJSON(formulaItems)
    const parsed = JSON.parse(jsonStr) as { results: Array<{ fileName: string; message: string }> }
    expect(parsed.results[0].fileName).toBe('=HYPERLINK("http://evil.example","click")')
    expect(parsed.results[0].message).toBe('+cmd|"/C calc"!A0')
  })

  it('orders JSON, CSV, and receipt exports by original inputIndex rather than completion order', () => {
    const completionOrderedItems: BatchItemResult[] = [
      {
        ...mockItems[0],
        id: 'input-third',
        inputIndex: 2,
        fileName: 'third.mp4',
        videoHash: '3333222233334444555566667777888811112222333344445555666677778888',
        // distinct statement identifiers: reusing mockItems[0]'s would trip the conflict check
        metadataHash: 'cccc222233334444555566667777888811112222333344445555666677778888',
        proofId: 'cccc333344445555666677778888999911112222333344445555666677778888',
        durationMs: 0,
      },
      {
        ...mockItems[0],
        id: 'input-first',
        inputIndex: 0,
        fileName: 'first.mp4',
        videoHash: '1111222233334444555566667777888811112222333344445555666677778888',
        durationMs: 250,
      },
      {
        ...mockItems[1],
        id: 'input-second',
        inputIndex: 1,
        fileName: 'second.mp4',
        durationMs: 15,
      },
    ]

    const sanitized = sanitizeBatchResults(completionOrderedItems)
    expect(sanitized.map((item) => ({ id: item.id, inputIndex: item.inputIndex, fileName: item.fileName }))).toEqual([
      { id: 'input-first', inputIndex: 0, fileName: 'first.mp4' },
      { id: 'input-second', inputIndex: 1, fileName: 'second.mp4' },
      { id: 'input-third', inputIndex: 2, fileName: 'third.mp4' },
    ])
    // 0 ms duration is preserved instead of coerced to null
    expect(sanitized[2].durationMs).toBe(0)

    const parsedJson = JSON.parse(exportBatchJSON(completionOrderedItems)) as {
      results: Array<{ id: string; inputIndex: number; fileName: string }>
    }
    expect(parsedJson.results.map((r) => r.id)).toEqual(['input-first', 'input-second', 'input-third'])

    const csvLines = exportBatchCSV(completionOrderedItems).split('\n')
    expect(csvLines[0]).toContain('Input Index,Input ID')
    expect(csvLines[1]).toContain('first.mp4')
    expect(csvLines[1].endsWith(',0,input-first')).toBe(true)
    expect(csvLines[2]).toContain('second.mp4')
    expect(csvLines[2].endsWith(',1,input-second')).toBe(true)
    expect(csvLines[3]).toContain('third.mp4')
    expect(csvLines[3].endsWith(',2,input-third')).toBe(true)

    const receipts = JSON.parse(exportReceiptCollection(completionOrderedItems)) as {
      receipts: Array<{ videoHash: string }>
    }
    expect(receipts.receipts.map((r) => r.videoHash)).toEqual([
      '1111222233334444555566667777888811112222333344445555666677778888',
      '3333222233334444555566667777888811112222333344445555666677778888',
    ])
  })

  it('preserves caller order and assigns fallback inputIndex when legacy items omit inputIndex', () => {
    const sanitized = sanitizeBatchResults(mockItems)
    expect(sanitized.map((i) => ({ id: i.id, inputIndex: i.inputIndex }))).toEqual([
      { id: 'item-1', inputIndex: 0 },
      { id: 'item-2', inputIndex: 1 },
    ])
  })

  it('boundArchiveFilename sanitizes traversal, unsafe characters, reserved names, and enforces max length', () => {
    expect(boundArchiveFilename('../../secret/folder/clip:01?.mp4')).toBe('clip_01.mp4')
    expect(boundArchiveFilename('..\\..\\CON.mp4')).toBe('item_CON.mp4')
    expect(boundArchiveFilename('...///...')).toBe('item')

    const longName = `${'a'.repeat(180)}.mp4`
    const bounded = boundArchiveFilename(longName)
    expect(bounded.length).toBeLessThanOrEqual(DEFAULT_MAX_ARCHIVE_FILENAME_LENGTH)
    expect(bounded.endsWith('.mp4')).toBe(true)

    const withDir = boundArchiveFilename('clip.mp4', { directory: '../receipts/2026', extension: 'json' })
    expect(withDir).toBe('receipts/2026/clip.json')
  })

  it('boundArchiveFilename fails closed on invalid maxLength bounds', () => {
    expect(() => boundArchiveFilename('clip.mp4', { maxLength: 0 })).toThrow(RangeError)
    expect(() => boundArchiveFilename('clip.mp4', { maxLength: 10 })).toThrow(RangeError)
    expect(() => boundArchiveFilename('clip.mp4', { maxLength: 300 })).toThrow(RangeError)
    expect(() => boundArchiveFilename('clip.mp4', { maxLength: 32.5 })).toThrow(RangeError)
  })

  it('buildBatchArchiveEntries prevents duplicate output paths deterministically across collisions and truncation', () => {
    const sharedPrefix = 'x'.repeat(30)
    const items: BatchItemResult[] = [
      makeItem({ id: 'src-1', fileName: 'evidence.mp4' }),
      makeItem({ id: 'src-2', fileName: 'Evidence.mp4' }),
      makeItem({ id: 'src-3', fileName: 'nested/dir/evidence.mp4' }),
      makeItem({ id: 'src-4', fileName: `${sharedPrefix}-first.mp4` }),
      makeItem({ id: 'src-5', fileName: `${sharedPrefix}-second.mp4` }),
    ]

    const firstRun = buildBatchArchiveEntries(items, { maxLength: 24 })
    const secondRun = buildBatchArchiveEntries(items, { maxLength: 24 })

    expect(firstRun.map((e) => e.outputPath)).toEqual(secondRun.map((e) => e.outputPath))

    const lowerPaths = firstRun.map((e) => e.outputPath.toLowerCase())
    expect(new Set(lowerPaths).size).toBe(items.length)

    for (const entry of firstRun) {
      expect(entry.outputPath.length).toBeLessThanOrEqual(24)
    }

    expect(firstRun[0].outputPath).toBe('evidence.mp4')
    expect(firstRun[1].outputPath).toBe('Evidence-2.mp4')
    expect(firstRun[2].outputPath).toBe('evidence-3.mp4')

    // Preserves 1:1 association between every exported result and its source item
    expect(firstRun.map((e) => e.sourceItemId)).toEqual(['src-1', 'src-2', 'src-3', 'src-4', 'src-5'])
    expect(firstRun.map((e) => e.sourceFileName)).toEqual(items.map((i) => i.fileName))
    expect(firstRun.map((e) => e.result.sourceItemId)).toEqual(['src-1', 'src-2', 'src-3', 'src-4', 'src-5'])
    expect(firstRun.map((e) => e.result.archiveFileName)).toEqual(firstRun.map((e) => e.outputPath))
  })

  it('exportBatchArchiveManifest serializes bounded collision-safe archive entries without raw media', () => {
    const items: BatchItemResult[] = [
      makeItem({ id: 'a', fileName: 'clip.mp4' }),
      makeItem({ id: 'b', fileName: 'clip.mp4' }),
    ]
    const json = exportBatchArchiveManifest(items, { directory: 'reports', extension: '.json', maxLength: 32 })
    const parsed = JSON.parse(json) as BatchArchiveManifest

    expect(parsed.protocol).toBe('harpocrates-batch-archive')
    expect(parsed.version).toBe(1)
    expect(parsed.maxFileNameLength).toBe(32)
    expect(parsed.totalEntries).toBe(2)
    expect(parsed.entries[0].outputPath).toBe('reports/clip.json')
    expect(parsed.entries[1].outputPath).toBe('reports/clip-2.json')
    expect(parsed.entries[0].sourceItemId).toBe('a')
    expect(parsed.entries[1].sourceItemId).toBe('b')
    expect(json).not.toContain('synthetic media')
  })

  describe('deterministic batch comparison export', () => {
    const hashA = 'aaaa1111222233334444555566667777aaaa1111222233334444555566667777'
    const hashB = 'bbbb1111222233334444555566667777bbbb1111222233334444555566667777'
    const hashC = 'cccc1111222233334444555566667777cccc1111222233334444555566667777'
    const hashD = 'dddd1111222233334444555566667777dddd1111222233334444555566667777'

    it('separates trust-context changes from added and removed files by statement identity', () => {
      const baseline = makeManifest(
        [
          makeReportItem({
            fileName: 'unchanged.mp4',
            videoHash: hashA,
            status: 'confirmed',
            tier: 'silent',
            chainStatus: 'Active',
          }),
          makeReportItem({
            fileName: 'revoked-later.mp4',
            videoHash: hashB,
            status: 'confirmed',
            tier: 'source',
            chainStatus: 'Active',
          }),
          makeReportItem({
            fileName: 'removed.mp4',
            videoHash: hashC,
            status: 'confirmed',
            tier: 'seal',
            chainStatus: 'Active',
          }),
        ],
        '2026-11-19T01:00:00.000Z',
      )

      const candidate = makeManifest(
        [
          makeReportItem({
            fileName: 'unchanged-renamed.mp4',
            videoHash: hashA.toUpperCase(),
            status: 'confirmed',
            tier: 'silent',
            chainStatus: 'Active',
            durationMs: 999,
          }),
          makeReportItem({
            fileName: 'revoked-later.mp4',
            videoHash: hashB,
            status: 'revoked',
            tier: 'source',
            chainStatus: 'Revoked',
          }),
          makeReportItem({
            fileName: 'added.mp4',
            videoHash: hashD,
            status: 'confirmed',
            tier: 'silent',
            chainStatus: 'Active',
          }),
        ],
        '2026-11-19T02:00:00.000Z',
      )

      const report = compareBatchManifests(baseline, candidate)

      expect(report.protocol).toBe(BATCH_COMPARISON_PROTOCOL)
      expect(report.version).toBe(BATCH_COMPARISON_VERSION)
      expect(report.summary).toEqual({
        baselineCount: 3,
        candidateCount: 3,
        addedCount: 1,
        removedCount: 1,
        trustContextChangedCount: 1,
        unchangedCount: 1,
      })

      expect(report.unchanged).toEqual([`video:${hashA}`])
      expect(report.added).toHaveLength(1)
      expect(report.added[0].statementId).toBe(`video:${hashD}`)
      expect(report.added[0].fileName).toBe('added.mp4')

      expect(report.removed).toHaveLength(1)
      expect(report.removed[0].statementId).toBe(`video:${hashC}`)
      expect(report.removed[0].fileName).toBe('removed.mp4')

      expect(report.trustContextChanges).toHaveLength(1)
      expect(report.trustContextChanges[0]).toEqual({
        statementId: `video:${hashB}`,
        fileName: 'revoked-later.mp4',
        baselineFileName: 'revoked-later.mp4',
        videoHash: hashB,
        changedFields: ['chainStatus', 'status'],
        before: {
          status: 'confirmed',
          tier: 'source',
          chainStatus: 'Active',
          metadataHash: 'aaaa222233334444555566667777888811112222333344445555666677778888',
          sourceHash: '1111222233334444555566667777888811112222333344445555666677778888',
        },
        after: {
          status: 'revoked',
          tier: 'source',
          chainStatus: 'Revoked',
          metadataHash: 'aaaa222233334444555566667777888811112222333344445555666677778888',
          sourceHash: '1111222233334444555566667777888811112222333344445555666677778888',
        },
      })
    })

    it('produces byte-for-byte deterministic JSON regardless of input item order', () => {
      const itemA = makeReportItem({ fileName: 'a.mp4', videoHash: hashA })
      const itemB = makeReportItem({ fileName: 'b.mp4', videoHash: hashB, status: 'confirmed' })
      const itemBRevoked = makeReportItem({
        fileName: 'b.mp4',
        videoHash: hashB,
        status: 'revoked',
        chainStatus: 'Revoked',
      })
      const itemC = makeReportItem({ fileName: 'c.mp4', videoHash: hashC })
      const itemD = makeReportItem({ fileName: 'd.mp4', videoHash: hashD })

      const jsonOrder1 = exportBatchComparisonJSON(
        JSON.stringify(makeManifest([itemA, itemB, itemC])),
        JSON.stringify(makeManifest([itemBRevoked, itemD, itemA])),
      )

      const jsonOrder2 = exportBatchComparisonJSON(
        JSON.stringify(makeManifest([itemC, itemA, itemB])),
        JSON.stringify(makeManifest([itemA, itemD, itemBRevoked])),
      )

      expect(jsonOrder1).toBe(jsonOrder2)
    })

    it('derives distinct statement identities for hashed, duplicate, and unhashed items', () => {
      expect(deriveStatementIdentity(makeReportItem({ videoHash: hashA.toUpperCase() }))).toBe(
        `video:${hashA}`,
      )
      expect(
        deriveStatementIdentity(
          makeReportItem({ fileName: 'copy.mp4', status: 'duplicate', videoHash: hashA }),
        ),
      ).toBe(`duplicate:${hashA}:copy.mp4`)
      expect(
        deriveStatementIdentity(
          makeReportItem({ fileName: 'oversized.mp4', fileSizeBytes: 500, videoHash: null }),
        ),
      ).toBe('file:oversized.mp4:500')
    })

    it('fails closed on unsupported manifest version, malformed JSON, count mismatch, or duplicate statement identity', () => {
      expect(() => parseBatchResultManifest('{not valid json')).toThrow(/malformed JSON/)

      expect(() =>
        parseBatchResultManifest(
          JSON.stringify({
            protocol: BATCH_REPORT_PROTOCOL,
            version: 2,
            exportedAt: '2026-11-19T00:00:00.000Z',
            totalCount: 0,
            results: [],
          }),
        ),
      ).toThrow(/Unsupported batch result manifest version/)

      expect(() =>
        parseBatchResultManifest(
          JSON.stringify({
            protocol: BATCH_REPORT_PROTOCOL,
            version: 1,
            exportedAt: '2026-11-19T00:00:00.000Z',
            totalCount: 2,
            results: [makeReportItem()],
          }),
        ),
      ).toThrow(/totalCount must match results\.length/)

      const duplicateManifest = makeManifest([
        makeReportItem({ fileName: 'first.mp4', videoHash: hashA }),
        makeReportItem({ fileName: 'second.mp4', videoHash: hashA }),
      ])
      expect(() =>
        compareBatchManifests(duplicateManifest, makeManifest([])),
      ).toThrow(/Duplicate statement identity in baseline manifest/)
    })
  })

  describe('result categories and checkpoint serialization', () => {
    it('adds result categories and per-category counts to JSON and CSV exports', () => {
      const items = [
        makeItem({ id: 'ok', fileName: 'ok.mp4', inputIndex: 0 }),
        makeItem({
          id: 'bad',
          fileName: 'bad.mp4',
          inputIndex: 1,
          status: 'malformed',
          videoHash: null,
          metadataHash: null,
          sourceHash: null,
        }),
      ]
      const report = JSON.parse(exportBatchJSON(items)) as BatchResultManifest
      expect(report.results.map((r) => r.resultCategory)).toEqual(['verified', 'failed'])
      expect(report.counts).toEqual({ verified: 1, skipped: 0, cancelled: 0, failed: 1, 'in-progress': 0 })
      expect(parseBatchResultManifest(JSON.stringify(report)).results[1].resultCategory).toBe('failed')

      const csv = exportBatchCSV(items).split('\n')
      expect(csv[0].endsWith('Result Category,Input Index,Input ID')).toBe(true)
      expect(csv[1].endsWith(',verified,0,ok')).toBe(true)
    })

    it('round-trips checkpoints and fails closed on malformed payloads', () => {
      const checkpoint: BatchVerificationCheckpoint = {
        protocol: 'harpocrates-batch-checkpoint',
        version: 1,
        createdAt: '2026-11-19T00:00:00.000Z',
        updatedAt: '2026-11-19T00:00:00.000Z',
        policy: { maxFileSizeBytes: 10, maxTotalSizeBytes: 20 },
        networkContext: { apiBase: 'http://127.0.0.1:5050', contractId: 'C1', network: 'testnet' },
        files: [
          {
            index: 0,
            inputIndex: 0,
            inputId: null,
            fileName: 'a.mp4',
            fileSizeBytes: 5,
            lastModified: 1,
            mimeType: 'video/mp4',
            sampleHash: 'ab'.repeat(32),
          },
        ],
        completed: [],
      }
      expect(parseBatchCheckpoint(exportBatchCheckpoint(checkpoint))).toEqual(checkpoint)

      expect(() => parseBatchCheckpoint('{not json')).toThrow(BatchCheckpointError)
      expect(() =>
        parseBatchCheckpoint(JSON.stringify({ ...checkpoint, files: [{ ...checkpoint.files[0], inputIndex: '0' }] })),
      ).toThrow(BatchCheckpointError)
      expect(() =>
        parseBatchCheckpoint(
          JSON.stringify({ ...checkpoint, completed: [{ index: 0, fileName: 'a.mp4', fileSizeBytes: 5, status: 'cancelled' }] }),
        ),
      ).toThrow(BatchCheckpointError)
    })
  })

  it('documents distinct public and owner-only field sets', () => {
    expect(EXPORT_PRIVACY_PROFILES.public.fields).toEqual(PUBLIC_EXPORT_FIELDS)
    expect(EXPORT_PRIVACY_PROFILES['owner-only'].fields).toEqual(OWNER_ONLY_EXPORT_FIELDS)
    expect(PUBLIC_EXPORT_FIELDS).not.toContain('fileName')
    expect(PUBLIC_EXPORT_FIELDS).not.toContain('issuerNote')
    expect(PUBLIC_EXPORT_FIELDS).not.toContain('duplicateOf')
    expect(OWNER_ONLY_EXPORT_FIELDS).toContain('fileName')
    expect(OWNER_ONLY_EXPORT_FIELDS).toContain('issuerNote')
  })

  it('public JSON export omits raw filenames, duplicate references, diagnostics, and private issuer notes', () => {
    const jsonStr = exportBatchJSON(mockItems, 'public')
    const parsed = JSON.parse(jsonStr) as {
      privacyProfile: string
      results: Record<string, unknown>[]
    }

    expect(parsed.privacyProfile).toBe('public')
    expect(parsed.results).toHaveLength(2)
    expect(Object.keys(parsed.results[0]).sort()).toEqual([...PUBLIC_EXPORT_FIELDS].sort())
    expect(jsonStr).not.toContain('evidence1.mp4')
    expect(jsonStr).not.toContain('large.mp4')
    expect(jsonStr).not.toContain('PRIVATE-ISSUER-NOTE-WHISTLEBLOWER-77')
    expect(jsonStr).not.toContain('INTERNAL-REVIEW-ONLY')
    expect(jsonStr).not.toContain('Total batch memory limit exceeded')
  })

  it('public CSV export omits raw filenames and private issuer notes', () => {
    const csvStr = exportBatchCSV(mockItems, 'public')
    const [headerLine] = csvStr.split('\n')

    expect(headerLine).toBe(
      'Status,Video Hash,Metadata Hash,Source Hash,Tier,Chain Status,Size (Bytes),Duration (ms),Result Category,Input Index',
    )
    expect(csvStr).not.toContain('evidence1.mp4')
    expect(csvStr).not.toContain('large.mp4')
    expect(csvStr).not.toContain('PRIVATE-ISSUER-NOTE-WHISTLEBLOWER-77')
    expect(csvStr).not.toContain('INTERNAL-REVIEW-ONLY')
  })

  it('fails closed when given an unsupported privacy profile', () => {
    const invalidProfile = 'unrestricted' as unknown as ExportPrivacyProfile
    expect(() => assertValidExportPrivacyProfile(invalidProfile)).toThrow(
      /Unsupported export privacy profile/,
    )
    expect(() => sanitizeBatchResults(mockItems, { profile: invalidProfile })).toThrow(
      /Unsupported export privacy profile/,
    )
    // A bare profile string is not silently treated as default owner-only options.
    expect(() =>
      sanitizeBatchResults(mockItems, 'public' as unknown as { profile: 'public' }),
    ).toThrow(TypeError)
    expect(() => exportBatchJSON(mockItems, invalidProfile)).toThrow(
      /Unsupported export privacy profile/,
    )
    expect(() => exportBatchCSV(mockItems, invalidProfile)).toThrow(
      /Unsupported export privacy profile/,
    )
  })

  it('public exports omit filename-bearing identity and archive fields but keep inputIndex order', () => {
    const items = [
      makeItem({ id: 'secret-witness-b.mp4', fileName: 'secret-witness-b.mp4', inputIndex: 1 }),
      makeItem({
        id: 'secret-witness-a.mp4',
        fileName: 'secret-witness-a.mp4',
        inputIndex: 0,
        videoHash: '2222222233334444555566667777888811112222333344445555666677778888',
        metadataHash: 'bbbb222233334444555566667777888811112222333344445555666677778888',
      }),
    ]
    const sanitized = sanitizeBatchResults(items, { profile: 'public', maxLength: 32 })
    expect(sanitized.map((r) => r.inputIndex)).toEqual([0, 1])
    for (const row of sanitized) {
      for (const key of ['id', 'sourceItemId', 'fileName', 'archiveFileName']) {
        expect(row).not.toHaveProperty(key)
      }
    }
    expect(() => sanitizeBatchResults(items, { profile: 'public', maxLength: 0 })).toThrow(RangeError)

    const json = exportBatchJSON(items, 'public')
    const csv = exportBatchCSV(items, 'public')
    for (const out of [json, csv]) {
      expect(out).not.toContain('secret-witness')
    }
    expect((JSON.parse(json) as BatchResultManifest).counts).toEqual({
      verified: 2,
      skipped: 0,
      cancelled: 0,
      failed: 0,
      'in-progress': 0,
    })
    expect(csv.split('\n')[1].endsWith(',verified,0')).toBe(true)
    // Public reports are not re-importable as owner manifests: they fail closed.
    expect(() => parseBatchResultManifest(json)).toThrow(/missing fileName/)
  })

  it('public exports still enforce conflict validation', () => {
    const conflicting: BatchItemResult[] = [
      mockItems[0],
      { ...mockItems[0], id: 'item-conflict', fileName: 'tampered.mp4', status: 'revoked', chainStatus: 'Revoked' },
    ]
    expect(() => exportBatchJSON(conflicting, 'public')).toThrow(BatchExportConflictError)
    expect(() => exportBatchCSV(conflicting, 'public')).toThrow(BatchExportConflictError)
  })

  describe('Preflight report exports (issue #1167)', () => {
    const mockPreflight: BatchPreflightReport = {
      totalFiles: 3,
      totalBytes: 5000000,
      validCount: 1,
      duplicateCount: 1,
      unsupportedCount: 1,
      oversizedCount: 0,
      hasIssues: true,
      canProceed: true,
      completedAt: '2026-11-22T20:00:00.000Z',
      duplicates: [
        {
          index: 1,
          fileName: 'evidence1.mp4',
          fileSizeBytes: 1024,
          duplicateOf: 'evidence1.mp4',
          reason: "Duplicate input matching 'evidence1.mp4' (1024 bytes).",
        },
      ],
      unsupported: [
        {
          index: 2,
          fileName: 'notes.txt',
          fileSizeBytes: 200,
          mimeType: 'text/plain',
          extension: '.txt',
          reason: "Unsupported format '.txt'.",
        },
      ],
      oversized: [],
    }

    it('exportPreflightReportJSON outputs structured preflight JSON', () => {
      const json = exportPreflightReportJSON(mockPreflight)
      const parsed = JSON.parse(json) as Record<string, unknown>
      expect(parsed.protocol).toBe('harpocrates-preflight-report')
      expect(parsed.totalFiles).toBe(3)
      expect(parsed.totalBytes).toBe(5000000)
      expect(parsed.validCount).toBe(1)
      expect(parsed.duplicateCount).toBe(1)
      expect(parsed.unsupportedCount).toBe(1)
      expect(parsed.duplicates).toHaveLength(1)
      expect(parsed.unsupported).toHaveLength(1)
    })

    it('exportPreflightReportCSV outputs formatted CSV report', () => {
      const csv = exportPreflightReportCSV(mockPreflight)
      expect(csv).toContain('Category,File Name,Size (Bytes),Details,Reason')
      expect(csv).toContain('Duplicate Input,evidence1.mp4,1024,Duplicate of evidence1.mp4')
      expect(csv).toContain('Unsupported Format,notes.txt,200')
    })

    it('exportBatchJSON embeds preflight metrics when provided', () => {
      const json = exportBatchJSON(mockItems, 'owner-only', mockPreflight)
      const parsed = JSON.parse(json) as Record<string, unknown>
      expect(parsed.protocol).toBe('harpocrates-batch-report')
      expect(parsed.preflight).toBeDefined()
      const pf = parsed.preflight as Record<string, unknown>
      expect(pf.totalFiles).toBe(3)
      expect(pf.duplicateCount).toBe(1)
      expect(pf.unsupportedCount).toBe(1)
    })

    it('public preflight exports drop filenames and filename-bearing reasons', () => {
      const json = exportPreflightReportJSON(mockPreflight, 'public')
      const csv = exportPreflightReportCSV(mockPreflight, 'public')
      for (const out of [json, csv]) {
        expect(out).not.toContain('evidence1.mp4')
        expect(out).not.toContain('notes.txt')
        expect(out).not.toContain('.txt')
      }
      expect(csv.split('\n')[0]).toBe('Category,Size (Bytes),Details,Input Index')
      const batchJson = exportBatchJSON(mockItems, 'public', mockPreflight)
      expect(batchJson).not.toContain('notes.txt')
    })

    it('escapes spreadsheet formulas in preflight CSV text columns', () => {
      const csv = exportPreflightReportCSV({
        ...mockPreflight,
        duplicates: [{ ...mockPreflight.duplicates[0], fileName: '=HYPERLINK("x")', duplicateOf: '+evil' }],
      })
      expect(csv).toContain(`"'=HYPERLINK(""x"")"`)
      expect(csv).not.toMatch(/,=HYPERLINK/)
    })
  })
})
