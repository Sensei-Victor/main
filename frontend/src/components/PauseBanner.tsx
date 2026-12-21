/*
 * PauseBanner -- surfaces the registry's emergency-pause state on the Studio
 * view so users know before they try to register.
 *
 * The banner is hidden by default and only renders when a registration domain is
 * paused. Expiry is rendered in the user's local time zone. When the scheduled
 * expiry has already elapsed, the banner says so and offers to re-read the
 * registry state instead of presenting the stale expiry as if it were still
 * ahead.
 */

import { AlertTriangle, Clock } from 'lucide-react'

export type PauseBannerProps = {
  /** Whether the registry contract is currently paused. */
  paused: boolean
  /** Unix epoch milliseconds when the pause expires (null when unbounded). */
  expiresAt?: number | null
  /** Injectable clock returning epoch milliseconds; defaults to Date.now. */
  now?: () => number
  /** Re-reads registry state when the scheduled expiry has already elapsed. */
  onRefresh?: () => void
}

function formatExpiry(expiresAt: number): string {
  try {
    return new Date(expiresAt).toLocaleString(undefined, {
      dateStyle: 'medium',
      timeStyle: 'short',
    })
  } catch {
    return new Date(expiresAt).toString()
  }
}

export function PauseBanner({ paused, expiresAt, now = Date.now, onRefresh }: PauseBannerProps) {
  if (!paused) return null

  const hasExpiry = typeof expiresAt === 'number' && Number.isFinite(expiresAt)
  const elapsed = hasExpiry && (expiresAt as number) <= now()

  return (
    <div
      role="alert"
      data-testid="pause-banner"
      className="flex items-start gap-3 rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-sm text-amber-900"
    >
      <AlertTriangle className="mt-0.5 h-5 w-5 flex-shrink-0" aria-hidden="true" />
      <div className="space-y-1">
        <p className="font-semibold">Registration is temporarily paused.</p>
        <p className="text-amber-800">
          New registrations will fail until the registry resumes.
        </p>
        {hasExpiry && elapsed && (
          <>
            <p className="flex items-center gap-1.5 text-amber-800">
              <Clock className="h-4 w-4" aria-hidden="true" />
              <span>
                The scheduled pause expiry (<strong>{formatExpiry(expiresAt as number)}</strong>) has
                already passed.
              </span>
            </p>
            <p className="text-amber-800">
              The registry state shown here may be stale. Refresh it to confirm whether the pause is
              still in effect.
            </p>
            {onRefresh && (
              <button
                type="button"
                onClick={onRefresh}
                className="rounded border border-amber-400 px-2 py-1 font-medium text-amber-900 hover:bg-amber-100"
              >
                Refresh registry state
              </button>
            )}
          </>
        )}
        {hasExpiry && !elapsed && (
          <p className="flex items-center gap-1.5 text-amber-800">
            <Clock className="h-4 w-4" aria-hidden="true" />
            <span>
              Pause expires at <strong>{formatExpiry(expiresAt as number)}</strong>
            </span>
          </p>
        )}
      </div>
    </div>
  )
}

export default PauseBanner
