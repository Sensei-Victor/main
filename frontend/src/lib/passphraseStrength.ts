export interface PassphraseStrengthResult {
  score: number; // 0 (critical) to 4 (strong)
  label: 'critical' | 'weak' | 'fair' | 'good' | 'strong';
  suggestions: string[];
  isAcceptable: boolean;
}

export const MIN_ACCEPTABLE_SCORE = 2;

/**
 * Bounded, local-only denylist of common passphrases and predictable words.
 * Evaluated synchronously without network requests or external telemetry.
 */
export const COMMON_WORDS: ReadonlySet<string> = new Set<string>([
  'password',
  'passphrase',
  'passw0rd',
  'p@ssword',
  'admin',
  'administrator',
  'welcome',
  'letmein',
  'qwerty',
  'qwertyuiop',
  'asdfgh',
  'zxcvbn',
  'iloveyou',
  'dragon',
  'monkey',
  'football',
  'baseball',
  'sunshine',
  'princess',
  'shadow',
  'master',
  'secret',
  'trustno1',
  'access',
  'default',
  'changeme',
  'guest',
  'stellar',
  'harpocrates',
  'wallet',
  'crypto',
  '123456',
  '12345678',
  '123456789',
  '000000',
  '111111',
  'abc123',
]);

const KEYBOARD_ROWS = [
  'qwertyuiop',
  'asdfghjkl',
  'zxcvbnm',
] as const;

const KEYBOARD_SEQUENCE_MIN_LENGTH = 4;
const NUMERIC_SEQUENCE_MIN_LENGTH = 3;

function hasLower(value: string): boolean {
  return /[a-z]/.test(value);
}

function hasUpper(value: string): boolean {
  return /[A-Z]/.test(value);
}

function hasDigit(value: string): boolean {
  return /[0-9]/.test(value);
}

function hasSymbol(value: string): boolean {
  return /[^L0-9A-Za-z]/.test(value);
}

function isCommonWord(value: string): boolean {
  const normalized = value.toLowerCase();
  if (COMMON_WORDS.has(normalized)) return true;
  for (const word of COMMON_WORDS) {
    if (normalized.includes(word)) return true;
  }
  return false;
}

function hasKeyboardSequence(value: string): boolean {
  const normalized = value.toLowerCase();
  if (normalized.length < KEYBOARD_SEQUENCE_MIN_LENGTH) return false;
  for (const row of KEYBOARD_ROWS) {
    const reversed = row.split('').reverse().join('');
    for (let i = 0; i <= row.length - KEYBOARD_SEQUENCE_MIN_LENGTH; i += 1) {
      const chunk = row.slice(i, i + KEYBOARD_SEQUENCE_MIN_LENGTH);
      if (normalized.includes(chunk)) return true;
      const revChunk = reversed.slice(i, i + KEYBOARD_SEQUENCE_MIN_LENGTH);
      if (normalized.includes(revChunk)) return true;
    }
  }
  return false;
}

function hasNumericSequence(value: string): boolean {
  if (value.length < NUMERIC_SEQUENCE_MIN_LENGTH) return false;
  let ascRun = 1;
  let descRun = 1;
  for (let i = 1; i < value.length; i += 1) {
    const prev = value.charCodeAt(i - 1);
    const curr = value.charCodeAt(i);
    const prevIsDigit = prev >= 48 && prev <= 57;
    const currIsDigit = curr >= 48 && curr <= 57;
    if (prevIsDigit && currIsDigit) {
      if (curr - prev === 1) {
        ascRun += 1;
        descRun = 1;
      } else if (prev - curr === 1) {
        descRun += 1;
        ascRun = 1;
      } else {
        ascRun = 1;
        descRun = 1;
      }
      if (ascRun >= NUMERIC_SEQUENCE_MIN_LENGTH || descRun >= NUMERIC_SEQUENCE_MIN_LENGTH) {
        return true;
      }
    } else {
      ascRun = 1;
      descRun = 1;
    }
  }
  return false;
}

/**
 * Synchronously estimates passphrase strength on a 0–4 scale using local-only
 * heuristics (length, character classes, bounded common-word denylist,
 * keyboard/numeric sequences, and repeated characters). Never transmits the
 * passphrase.
 */
export function estimatePassphraseStrength(passphrase: string): PassphraseStrengthResult {
  const value = passphrase ?? '';
  const length = value.length;
  const suggestions: string[] = [];

  if (length === 0) {
    return {
      score: 0,
      label: 'critical',
      suggestions: ['Enter a passphrase.'],
      isAcceptable: false,
    };
  }

  let score = 0;

  if (length >= 8) score += 1;
  if (length >= 12) score += 1;
  if (length >= 16) score += 1;
  if (length < 8) suggestions.push('Use at least 8 characters.');
  if (length > 0 && length < 12) suggestions.push('Consider 12 or more characters.');

  const classesCount = [hasLower, hasUpper, hasDigit, hasSymbol].filter((fn) => fn(value)).length;
  if (classesCount >= 2) score += 1;
  if (classesCount >= 3) score += 1;
  if (classesCount < 2) suggestions.push('Mix letters, numbers, and symbols.');

  if (isCommonWord(value)) {
    score -= 2;
    suggestions.push('Avoid common words and predictable patterns.');
  }

  if (hasKeyboardSequence(value) || hasNumericSequence(value)) {
    score -= 1;
    suggestions.push('Avoid keyboard and numeric sequences.');
  }

  if (/(.)\1{2}/.test(value)) {
    score -= 1;
    suggestions.push('Avoid repeated characters.');
  }

  score = Math.max(0, Math.min(4, score));

  const label = (score <= 0 ? 'critical' : score === 1 ? 'weak' : score === 2 ? 'fair' : score === 3 ? 'good' : 'strong') as PassphraseStrengthResult['label'];

  if (suggestions.length === 0) {
    suggestions.push('Strong passphrase.');
  }

  return {
    score,
    label,
    suggestions,
    isAcceptable: score >= MIN_ACCEPTABLE_SCORE,
  };
}
