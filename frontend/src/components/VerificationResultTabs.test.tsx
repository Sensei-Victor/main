import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { VerificationResultTabs } from './VerificationResultTabs'
import type { ResolvedVerifiedStatementIdentity } from '../services/verificationFlow'
import type { ChainProofRecord } from '../stellarTypes'
import { expectNoA11yViolations, runAxe } from '../test/axeA11y'

function createSyntheticIdentity(
  overrides: Partial<ResolvedVerifiedStatementIdentity> = {},
): ResolvedVerifiedStatementIdentity {
  return {
    statementKey: 'stmt:synthetic-1',
    statementDigest: 'a'.repeat(64),
    proofId: 'proof-synthetic-001',
    metadataHash: 'b'.repeat(64),
    chainSource: 'soroban-testnet',
    matchingEvents: [
      {
        id: 101,
        tier: 'silent',
        tx_hash: 'c'.repeat(64),
        created_at: '2026-01-01T00:00:00Z',
        video_hash: 'a'.repeat(64),
      },
    ],
    ...overrides,
  }
}

const SYNTHETIC_CHAIN_PROOF: ChainProofRecord = {
  tier: 'silent',
  status: 1,
  metadataHash: 'b'.repeat(64),
  videoHash: 'a'.repeat(64),
  proofId: 'proof-synthetic-001',
}

describe('VerificationResultTabs', () => {
  it('renders every tab as a direct child of the ARIA tablist', () => {
    render(
      <VerificationResultTabs
        identity={createSyntheticIdentity()}
        status="verified"
        offline={false}
        chainProof={SYNTHETIC_CHAIN_PROOF}
      />,
    )

    const tablist = screen.getByRole('tablist', {
      name: /verification result perspectives/i,
    })
    const tabs = screen.getAllByRole('tab')
    expect(tabs).toHaveLength(3)

    const directChildren = Array.from(tablist.children)
    expect(directChildren).toHaveLength(tabs.length)
    for (const [index, child] of directChildren.entries()) {
      expect(child).toBe(tabs[index])
      expect(child.tagName).toBe('BUTTON')
      expect(child.getAttribute('role')).toBe('tab')
    }

    expect(tabs[0]).toHaveAttribute('aria-selected', 'true')
    expect(tabs[0]).toHaveAttribute('tabindex', '0')
    expect(tabs[1]).toHaveAttribute('aria-selected', 'false')
    expect(tabs[1]).toHaveAttribute('tabindex', '-1')
    expect(tabs[2]).toHaveAttribute('aria-selected', 'false')
    expect(tabs[2]).toHaveAttribute('tabindex', '-1')

    const panel = screen.getByRole('tabpanel')
    expect(panel).toHaveAttribute('id', tabs[0].getAttribute('aria-controls'))
    expect(panel).toHaveAttribute('aria-labelledby', tabs[0].getAttribute('id'))
  })

  it('supports ArrowRight, ArrowDown, ArrowLeft, ArrowUp, Home, and End keyboard navigation with wrapping', () => {
    render(
      <VerificationResultTabs
        identity={createSyntheticIdentity()}
        status="verified"
        offline={false}
        chainProof={SYNTHETIC_CHAIN_PROOF}
      />,
    )

    const summaryTab = screen.getByRole('tab', { name: 'Summary' })
    const chainTab = screen.getByRole('tab', { name: 'Chain binding' })
    const corroborationTab = screen.getByRole('tab', { name: 'Event corroboration' })

    summaryTab.focus()
    expect(document.activeElement).toBe(summaryTab)

    // ArrowRight moves forward: Summary -> Chain binding
    fireEvent.keyDown(summaryTab, { key: 'ArrowRight' })
    expect(chainTab).toHaveAttribute('aria-selected', 'true')
    expect(chainTab).toHaveAttribute('tabindex', '0')
    expect(summaryTab).toHaveAttribute('tabindex', '-1')
    expect(document.activeElement).toBe(chainTab)
    expect(screen.getByRole('tabpanel')).toHaveAttribute(
      'aria-labelledby',
      chainTab.getAttribute('id'),
    )

    // ArrowDown moves forward: Chain binding -> Event corroboration
    fireEvent.keyDown(chainTab, { key: 'ArrowDown' })
    expect(corroborationTab).toHaveAttribute('aria-selected', 'true')
    expect(document.activeElement).toBe(corroborationTab)

    // ArrowRight wraps from last tab to first tab: Event corroboration -> Summary
    fireEvent.keyDown(corroborationTab, { key: 'ArrowRight' })
    expect(summaryTab).toHaveAttribute('aria-selected', 'true')
    expect(document.activeElement).toBe(summaryTab)

    // ArrowLeft wraps from first tab to last tab: Summary -> Event corroboration
    fireEvent.keyDown(summaryTab, { key: 'ArrowLeft' })
    expect(corroborationTab).toHaveAttribute('aria-selected', 'true')
    expect(document.activeElement).toBe(corroborationTab)

    // ArrowUp moves backward: Event corroboration -> Chain binding
    fireEvent.keyDown(corroborationTab, { key: 'ArrowUp' })
    expect(chainTab).toHaveAttribute('aria-selected', 'true')
    expect(document.activeElement).toBe(chainTab)

    // End jumps to last tab
    fireEvent.keyDown(chainTab, { key: 'End' })
    expect(corroborationTab).toHaveAttribute('aria-selected', 'true')
    expect(document.activeElement).toBe(corroborationTab)

    // Home jumps to first tab
    fireEvent.keyDown(corroborationTab, { key: 'Home' })
    expect(summaryTab).toHaveAttribute('aria-selected', 'true')
    expect(document.activeElement).toBe(summaryTab)

    // Unhandled key leaves active tab unchanged
    fireEvent.keyDown(summaryTab, { key: 'Escape' })
    expect(summaryTab).toHaveAttribute('aria-selected', 'true')
    expect(document.activeElement).toBe(summaryTab)
  })

  it('resets active tab when the verified statement identity changes', () => {
    const { rerender } = render(
      <VerificationResultTabs
        identity={createSyntheticIdentity({ statementKey: 'stmt:first' })}
        status="verified"
        offline={false}
        chainProof={SYNTHETIC_CHAIN_PROOF}
      />,
    )

    const chainTab = screen.getByRole('tab', { name: 'Chain binding' })
    fireEvent.click(chainTab)
    expect(chainTab).toHaveAttribute('aria-selected', 'true')

    rerender(
      <VerificationResultTabs
        identity={createSyntheticIdentity({ statementKey: 'stmt:second' })}
        status="verified"
        offline={false}
        chainProof={SYNTHETIC_CHAIN_PROOF}
      />,
    )

    expect(screen.getByRole('tab', { name: 'Summary' })).toHaveAttribute(
      'aria-selected',
      'true',
    )
    expect(screen.getByRole('tab', { name: 'Chain binding' })).toHaveAttribute(
      'aria-selected',
      'false',
    )
  })

  it('passes axe-core WCAG 2.2 AA checks on rendered tabs', async () => {
    const { container } = render(
      <VerificationResultTabs
        identity={createSyntheticIdentity()}
        status="verified"
        offline={false}
        chainProof={SYNTHETIC_CHAIN_PROOF}
      />,
    )

    const summaryResults = await runAxe(container)
    expectNoA11yViolations(summaryResults, 'VerificationResultTabs (summary)')

    fireEvent.click(screen.getByRole('tab', { name: 'Chain binding' }))
    const chainResults = await runAxe(container)
    expectNoA11yViolations(chainResults, 'VerificationResultTabs (chain)')

    fireEvent.click(screen.getByRole('tab', { name: 'Event corroboration' }))
    const corroborationResults = await runAxe(container)
    expectNoA11yViolations(corroborationResults, 'VerificationResultTabs (corroboration)')
  })

  it('fails axe-core aria-required-children when a tablist contains invalid child roles', async () => {
    const { container } = render(
      <div role="tablist" aria-label="Broken tablist fixture">
        <div role="group">
          <button type="button" role="tab" aria-selected="true">
            Summary
          </button>
        </div>
      </div>,
    )

    const results = await runAxe(container)
    expect(results.violations.some((violation) => violation.id === 'aria-required-children')).toBe(
      true,
    )
  })
})
