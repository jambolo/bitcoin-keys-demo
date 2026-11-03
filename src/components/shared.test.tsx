import { describe, expect, it, vi } from 'vitest'
import { screen } from '@testing-library/react'
import { renderWithTheme } from '@/test/render'
import { QRCodeDisplay } from './QRCodeDisplay'
import { CodeValue } from './CodeValue'
import { CopyButton } from './CopyButton'
import { BitcoinErrorBoundary } from './BitcoinErrorBoundary'
import { ErrorFallback } from '@/ErrorFallback'

describe('QRCodeDisplay', () => {
  it('renders an SVG QR code image for the value', async () => {
    renderWithTheme(<QRCodeDisplay value="bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4" title="Address" />)
    const image = await screen.findByRole('img', { name: 'QR code: Address' })
    expect(image.getAttribute('src')).toMatch(/^data:image\/svg\+xml/)
  })

  it('renders nothing without a value', () => {
    const { container } = renderWithTheme(<QRCodeDisplay value="" title="Empty" />)
    expect(container).toBeEmptyDOMElement()
  })
})

describe('CodeValue and CopyButton', () => {
  it('shows the label, value, and caption', () => {
    renderWithTheme(<CodeValue label="Label" value="abc" caption="note" testId="v" />)
    expect(screen.getByText('Label')).toBeInTheDocument()
    expect(screen.getByTestId('v')).toHaveTextContent('abc')
    expect(screen.getByText('note')).toBeInTheDocument()
  })

  it('copies the value', async () => {
    const { user } = renderWithTheme(<CodeValue label="Thing" value="copied text" copyable />)
    await user.click(screen.getByRole('button', { name: 'Copy Thing' }))
    expect(await navigator.clipboard.readText()).toBe('copied text')
    expect(await screen.findByTitle('Copied')).toBeInTheDocument()
  })

  it('disables copying an empty value', () => {
    renderWithTheme(<CopyButton value="" />)
    expect(screen.getByRole('button', { name: 'Copy value' })).toBeDisabled()
  })
})

describe('error handling', () => {
  function Boom(): never {
    throw new Error('boom')
  }

  it('BitcoinErrorBoundary shows a fallback with the message', () => {
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => {})
    renderWithTheme(
      <BitcoinErrorBoundary fallbackTitle="Page Error">
        <Boom />
      </BitcoinErrorBoundary>,
    )
    expect(screen.getByText('Page Error')).toBeInTheDocument()
    expect(screen.getByText('boom')).toBeInTheDocument()
    consoleError.mockRestore()
  })

  it('ErrorFallback shows the error and resets', async () => {
    const reset = vi.fn()
    const { user } = renderWithTheme(<ErrorFallback error={new Error('failure')} resetErrorBoundary={reset} />)
    expect(screen.getByText('failure')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Try Again' }))
    expect(reset).toHaveBeenCalled()
  })
})
