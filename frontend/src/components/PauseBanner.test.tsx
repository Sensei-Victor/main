import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { PauseBanner } from './PauseBanner'

describe('PauseBanner', () => {
  it('hides the banner when not paused', () => {
    render(<PauseBanner paused={false} expiresAt={null} />)
    expect(screen.queryByTestId('pause-banner')).not.toBeInTheDocument()
  })

  it('shows the banner and local expiry time when paused', () => {
    const expiresAt = new Date('2030-01-02T03:04:05Z').getTime()
    const now = new Date('2029-12-31T23:59:59Z').getTime()
    render(<PauseBanner paused={true} expiresAt={expiresAt} now={() => now} />)

    const banner = screen.getByTestId('pause-banner')
    expect(banner).toBeInTheDocument()
    expect(banner).toHaveTextContent(/Registration is temporarily paused/)

    // Expiry is rendered in the local time zone.
    const local = new Date(expiresAt).toLocaleString(undefined, {
      dateStyle: 'medium',
      timeStyle: 'short',
    })
    expect(banner).toHaveTextContent(new RegExp(local.replace(/[.*?()[[*^$|\\\\/]/g, '\\$&')))
    expect(banner).toHaveTextContent(/Pause expires at/)
    expect(banner).not.toHaveTextContent(/has already passed/)
  })

  it('hides the banner when the pause state read fails (null)', () => {
    render(<PauseBanner paused={Boolean(null)} expiresAt={null} />)
    expect(screen.queryByTestId('pause-banner')).not.toBeInTheDocument()
  })

  it('renders without an expiry time when none is provided', () => {
    render(<PauseBanner paused={true} expiresAt={null} />)
    const banner = screen.getByTestId('pause-banner')
    expect(banner).toBeInTheDocument()
    expect(banner).not.toHaveTextContent(/Pause expires at/)
    expect(banner).not.toHaveTextContent(/has already passed/)
  })

  it('reports an elapsed expiry instead of presenting it as upcoming', () => {
    const expiresAt = new Date('2024-05-06T07:08:09Z').getTime()
    const now = new Date('2026-01-01T00:00:00Z').getTime()
    render(<PauseBanner paused={true} expiresAt={expiresAt} now={() => now} />)

    const banner = screen.getByTestId('pause-banner')
    expect(banner).toBeInTheDocument()
    expect(banner).not.toHaveTextContent(/Pause expires at/)
    expect(banner).toHaveTextContent(/has already passed/)
    expect(banner).toHaveTextContent(/may be stale\. Refresh it to confirm/)

    // The elapsed expiry time itself is still shown in local time.
    const local = new Date(expiresAt).toLocaleString(undefined, {
      dateStyle: 'medium',
      timeStyle: 'short',
    })
    expect(banner).toHaveTextContent(new RegExp(local.replace(/[.*?()[[*^$|\\\\/]/g, '\\$&')))
  })

  it('treats an expiry exactly at the clock boundary as elapsed', () => {
    const boundary = new Date('2026-02-03T04:05:06Z').getTime()
    render(<PauseBanner paused={true} expiresAt={boundary} now={() => boundary} />)

    const banner = screen.getByTestId('pause-banner')
    expect(banner).toHaveTextContent(/has already passed/)
    expect(banner).not.toHaveTextContent(/Pause expires at/)
  })

  it('invokes onRefresh from the elapsed-expiry refresh control', () => {
    const expiresAt = new Date('2024-05-06T07:08:09Z').getTime()
    const onRefresh = vi.fn()
    render(
      <PauseBanner
        paused={true}
        expiresAt={expiresAt}
        now={() => expiresAt + 1}
        onRefresh={onRefresh}
      />,
    )

    fireEvent.click(screen.getByRole('button', { name: /refresh registry state/i }))
    expect(onRefresh).toHaveBeenCalledTimes(1)
  })
})
