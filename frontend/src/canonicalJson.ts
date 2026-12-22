const HEX_DIGEST_FIELDS = ['sourceHash', 'proofId'] as const
const HEX_32_PATTERN = /^[0-9a-fA-F]{64}$/
const NON_FINITE_MESSAGE = 'metadata must not contain non-finite numbers (NaN or Infinity)'

function compareCodePoints(left: string, right: string): number {
  const leftPoints = Array.from(left)
  const rightPoints = Array.from(right)
  const shared = Math.min(leftPoints.length, rightPoints.length)
  for (let index = 0; index < shared; index++) {
    const a = leftPoints[index].codePointAt(0) as number
    const b = rightPoints[index].codePointAt(0) as number
    if (a !== b) return a < b ? -1 : 1
  }
  return leftPoints.length - rightPoints.length
}

function escapeCanonicalString(value: string): string {
  let encoded = '"'
  for (const character of value) {
    const codePoint = character.codePointAt(0) as number
    switch (codePoint) {
      case 0x22:
        encoded += '\\"'
        break
      case 0x5c:
        encoded += '\\\\'
        break
      case 0x08:
        encoded += '\\b'
        break
      case 0x0c:
        encoded += '\\f'
        break
      case 0x0a:
        encoded += '\\n'
        break
      case 0x0d:
        encoded += '\\r'
        break
      case 0x09:
        encoded += '\\t'
        break
      default:
        if (codePoint >= 0x20 && codePoint <= 0x7e) {
          encoded += character
        } else if (codePoint <= 0xffff) {
          encoded += '\\u' + codePoint.toString(16).padStart(4, '0')
        } else {
          const offset = codePoint - 0x10000
          const high = 0xd800 + (offset >> 10)
          const low = 0xdc00 + (offset & 0x3ff)
          encoded +=
            '\\u' +
            high.toString(16).padStart(4, '0') +
            '\\u' +
            low.toString(16).padStart(4, '0')
        }
    }
  }
  return encoded + '"'
}

function hasNonFiniteNumber(value: unknown): boolean {
  const stack: unknown[] = [value]
  while (stack.length > 0) {
    const current = stack.pop()
    if (typeof current === 'number') {
      if (!Number.isFinite(current)) return true
    } else if (Array.isArray(current)) {
      stack.push(...current)
    } else if (current && typeof current === 'object') {
      stack.push(...Object.values(current as Record<string, unknown>))
    }
  }
  return false
}

function normalizeHexDigests(value: unknown): unknown {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return value
  }
  const record = value as Record<string, unknown>
  let normalized: Record<string, unknown> | null = null
  for (const field of HEX_DIGEST_FIELDS) {
    const fieldValue = record[field]
    if (
      typeof fieldValue === 'string' &&
      HEX_32_PATTERN.test(fieldValue) &&
      fieldValue !== fieldValue.toLowerCase()
    ) {
      if (normalized === null) normalized = { ...record }
      normalized[field] = fieldValue.toLowerCase()
    }
  }
  return normalized ?? value
}

function serializeCanonical(value: unknown): string | undefined {
  if (value === null) {
    return 'null'
  }

  if (typeof value === 'boolean') {
    return value ? 'true' : 'false'
  }

  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error(NON_FINITE_MESSAGE)
    return JSON.stringify(value)
  }

  if (typeof value === 'string') {
    return escapeCanonicalString(value)
  }

  if (Array.isArray(value)) {
    const items = value.map((item) => {
      const serialized = serializeCanonical(item)
      return serialized === undefined ? 'null' : serialized
    })
    return '[' + items.join(',') + ']'
  }

  if (typeof value === 'object') {
    const record = value as Record<string, unknown>
    const entries: string[] = []
    for (const key of Object.keys(record).sort(compareCodePoints)) {
      const serialized = serializeCanonical(record[key])
      if (serialized === undefined) continue
      entries.push(escapeCanonicalString(key) + ':' + serialized)
    }
    return '{' + entries.join(',') + '}'
  }

  return undefined
}

/**
 * Serialise a JSON-serialisable value to the canonical encoding shared with
 * the Python backend and CLI: recursive object-key sorting by Unicode code
 * point, compact separators, ASCII-only escaping, top-level
 * `sourceHash`/`proofId` hex folding, and rejection of non-finite numbers.
 */
export function canonicalJson(value: unknown): string {
  if (hasNonFiniteNumber(value)) {
    throw new Error(NON_FINITE_MESSAGE)
  }
  const serialized = serializeCanonical(normalizeHexDigests(value))
  if (serialized === undefined) {
    throw new TypeError('value is not JSON-serialisable')
  }
  return serialized
}
