// @vitest-environment jsdom
import { describe, expect, it, vi } from 'vitest';
import { renderHook, act } from '@testing-library/react';
import { useEvidence } from './useEvidence';
import type { HashProgress } from '../utils';

vi.mock('../workers/fileHashWorkerClient', () => ({
  hashFileInWorker: vi.fn(async (file: File, onProgress: (p: HashProgress) => void) => {
    const p1 = { processedBytes: 50, totalBytes: 100, percentage: 50 };
    const p2 = { processedBytes: 75, totalBytes: 100, percentage: 50 }; // same percent
    onProgress(p1);
    onProgress(p2);
    // Stay pending so later flow stages cannot overwrite the progress message.
    return new Promise<string>(() => {});
  }),
}));

vi.mock('../services/evidenceService', () => ({
  embedVideo: vi.fn(async () => ({
    embeddedBlob: new Blob([], { type: 'video/mp4' }),
    embeddedHash: 'embeddedHash',
    metadataHash: 'metadataHash',
  })),
}));

vi.mock('../stellar', () => ({
  getWalletNetwork: vi.fn(async () => 'TESTNET'),
  CONTRACT_NETWORK_PASSTHRASE: 'Testnet',
  registerProofOnStellar: vi.fn(async () => ({ status: 'success' })),
}));

vi.mock('../networkGuard', () => ({
  checkNetworkMatch: vi.fn(() => ({ ok: true })),
}));

describe('useEvidence progress announcement deduplication', () => {
  it('only updates message when percentage changes', async () => {
    const { result } = renderHook(() => useEvidence());
    const file = new File(['data'], 'video.mp4', { type: 'video/mp4' });
    await act(async () => {
      void result.current.handleEvidence(file);
      await Promise.resolve();
    });
    // The second update has the same percentage, so the first announcement stays.
    expect(result.current.message).toContain('50%');
    expect(result.current.message).toContain('(50 / 100 bytes)');
    expect(result.current.hashProgress?.processedBytes).toBe(75);
  });
});
