import { describe, expect, it } from 'vitest';
import {
  COMMON_WORDS,
  MIN_ACCEPTABLE_SCORE,
  estimatePassphraseStrength,
} from './passphraseStrength';

describe('estimatePassphraseStrength', () => {
  it('ships a bounded non-empty common-passphrase denylist', () => {
    expect(COMMON_WORDS.size).toBeGreaterThanOrEqual(20);
    expect(COMMON_WORDS.size).toBeLessThanOrEqual(100);
    expect(COMMON_WORDS.has('password')).toBe(true);
    expect(COMMON_WORDS.has('qwerty')).toBe(true);
  });

  it('rejects Password123 via denylist and numeric sequence penalties', () => {
    const result = estimatePassphraseStrength('Password123');
    expect(result.score).toBe(0);
    expect(result.label).toBe('critical');
    expect(result.isAcceptable).toBe(false);
    expect(result.suggestions).toContain('Avoid common words and predictable patterns.');
    expect(result.suggestions).toContain('Avoid keyboard and numeric sequences.');
  });

  it('penalizes common denylisted words case-insensitively', () => {
    const result = estimatePassphraseStrength('MyLetMeIn!9');
    expect(result.score).toBeLessThan(MIN_ACCEPTABLE_SCORE);
    expect(result.isAcceptable).toBe(false);
    expect(result.suggestions).toContain('Avoid common words and predictable patterns.');
  });

  it('penalizes forward and reverse keyboard sequences of length >= 4', () => {
    const forward = estimatePassphraseStrength('XyZ!qwer89');
    expect(forward.suggestions).toContain('Avoid keyboard and numeric sequences.');

    const reverse = estimatePassphraseStrength('XyZ!poiu89');
    expect(reverse.suggestions).toContain('Avoid keyboard and numeric sequences.');
  });

  it('penalizes ascending and descending numeric sequences of length >= 3', () => {
    const ascending = estimatePassphraseStrength('MyUnique456!');
    expect(ascending.suggestions).toContain('Avoid keyboard and numeric sequences.');

    const descending = estimatePassphraseStrength('MyUnique987!');
    expect(descending.suggestions).toContain('Avoid keyboard and numeric sequences.');
  });

  it('does not penalize short non-sequential boundary fragments', () => {
    // 2-digit runs ("12", "34") and 3-char keyboard fragment ("qwe") stay below thresholds
    const result = estimatePassphraseStrength('qwe!Rty#12ab34');
    expect(result.suggestions).not.toContain('Avoid keyboard and numeric sequences.');
    expect(result.suggestions).not.toContain('Avoid common words and predictable patterns.');
    expect(result.score).toBe(4);
    expect(result.label).toBe('strong');
    expect(result.isAcceptable).toBe(true);
  });

  it('keeps strong passphrases acceptable and synchronous', () => {
    const result = estimatePassphraseStrength('CorrectHorseBatteryStaple');
    expect(result.score).toBe(4);
    expect(result.label).toBe('strong');
    expect(result.isAcceptable).toBe(true);
    expect(result.suggestions).toEqual(['Strong passphrase.']);
  });

  it('handles empty passphrase as critical and unacceptable', () => {
    const result = estimatePassphraseStrength('');
    expect(result.score).toBe(0);
    expect(result.label).toBe('critical');
    expect(result.isAcceptable).toBe(false);
    expect(result.suggestions).toEqual(['Enter a passphrase.']);
  });
});
