import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { LazyFallback } from './LazyFallback'

describe('LazyFallback', () => {
  it('renders a single readable status announcement without raw HTML entities or duplicate aria-label', () => {
    render(<LazyFallback label="Studio" />)

    const status = screen.getByRole('status')
    expect(status).toHaveAttribute('aria-live', 'polite')
    expect(status).toHaveAttribute('aria-atomic', 'true')
    expect(status).toHaveAttribute('aria-busy', 'true')
    expect(status).not.toHaveAttribute('aria-label')
    expect(status).toHaveTextContent('Loading Studio\u2026')
    expect(status.textContent).not.toContain('&mdquo;')
  })

  it('uses the default readable message when label is omitted or blank', () => {
    const { rerender } = render(<LazyFallback />)
    expect(screen.getByRole('status')).toHaveTextContent('Loading workspace\u2026')

    rerender(<LazyFallback label="   " />)
    expect(screen.getByRole('status')).toHaveTextContent('Loading workspace\u2026')
  })

  it('keeps focus on an existing control when mounting', () => {
    const { rerender } = render(
      <div>
        <button type="button">Navigation</button>
      </div>,
    )

    const navButton = screen.getByRole('button', { name: 'Navigation' })
    navButton.focus()
    expect(document.activeElement).toBe(navButton)

    rerender(
      <div>
        <button type="button">Navigation</button>
        <LazyFallback label="Studio" />
      </div>,
    )

    expect(document.activeElement).toBe(navButton)
  })

  it('moves focus to the fallback when it replaces the previously focused element', () => {
    const { rerender } = render(
      <div>
        <button type="button">Open Studio</button>
      </div>,
    )

    const triggerButton = screen.getByRole('button', { name: 'Open Studio' })
    triggerButton.focus()
    expect(document.activeElement).toBe(triggerButton)

    rerender(
      <div>
        <LazyFallback label="Studio" />
      </div>,
    )

    expect(document.activeElement).toBe(screen.getByTestId('lazy-workspace-loading'))
  })
})
