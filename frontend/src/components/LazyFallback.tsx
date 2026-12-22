import { useEffect, useRef } from 'react'

export interface LazyFallbackProps {
  /** Workspace or view name shown in the loading status announcement. */
  label?: string
}

const DEFAULT_LOADING_LABEL = 'Loading workspace'

function formatLoadingMessage(label: string): string {
  const trimmed = label.trim()
  if (!trimmed) {
    return `${DEFAULT_LOADING_LABEL}\u2026`
  }
  const base = /^loading\b/i.test(trimmed) ? trimmed : `Loading ${trimmed}`
  return /(?:\u2026|\.\.\.)$/.test(base) ? base : `${base}\u2026`
}

/**
 * Suspense fallback for lazily loaded workspaces.
 *
 * Renders a single polite status announcement without duplicating it via
 * `aria-label`, and only moves focus to itself when the previously focused
 * element was removed (replaced by this fallback).
 */
export function LazyFallback({ label = DEFAULT_LOADING_LABEL }: LazyFallbackProps) {
  const ref = useRef<HTMLDivElement>(null)
  const message = formatLoadingMessage(label)

  useEffect(() => {
    const activeElement = document.activeElement
    const focusWasLost =
      !activeElement ||
      activeElement === document.body ||
      activeElement === document.documentElement ||
      !activeElement.isConnected

    if (focusWasLost) {
      ref.current?.focus()
    }
  }, [])

  return (
    <div
      ref={ref}
      data-testid="lazy-workspace-loading"
      className="lazy-fallback"
      role="status"
      aria-live="polite"
      aria-atomic="true"
      aria-busy="true"
      tabIndex={-1}
      style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        minHeight: '40vh',
        color: '#c8ceff',
        fontSize: '0.95rem',
        letterSpacing: '0.08em',
        textTransform: 'uppercase',
      }}
    >
      <span>{message}</span>
    </div>
  )
}

export default LazyFallback
