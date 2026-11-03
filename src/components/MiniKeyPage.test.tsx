import { describe, expect, it } from 'vitest'
import { screen } from '@testing-library/react'
import { MiniKeyPage } from './MiniKeyPage'
import { renderWithTheme } from '@/test/render'
import { validateMiniKey } from '@/lib/mini-key'

const WIKI_MINI_KEY = 'S6c56bnXQiBjk9mqSYE7ykVQ7NzrRy'
const WIKI_PRIVATE_KEY = '4c7a9640c72dc2099f23715d0c8a0d8a35f8906e3cab61dd3f78b67bf887c9ab'

describe('MiniKeyPage', () => {
  it('shows no status without input', () => {
    renderWithTheme(<MiniKeyPage />)
    expect(screen.getByText('No Input')).toBeInTheDocument()
  })

  it('derives the full key chain from a valid mini key', async () => {
    const { user } = renderWithTheme(<MiniKeyPage />)
    await user.click(screen.getByLabelText('Mini Key'))
    await user.paste(WIKI_MINI_KEY)
    expect(screen.getByText('Valid')).toBeInTheDocument()
    expect(screen.getByTestId('mini-private-key')).toHaveTextContent(WIKI_PRIVATE_KEY)
    expect(screen.getByText(/000f2453798ad4f951eecced2242eaef3e1cbc8a7c813c203ac7ffe57060355d/)).toBeInTheDocument()
    expect(screen.getAllByText('Compressed WIF').length).toBeGreaterThan(0)
    expect(screen.getByText(/P2PKH, uncompressed key/)).toBeInTheDocument()
  })

  it('updates the derivation when the mini key changes and clears it when invalid', async () => {
    const { user } = renderWithTheme(<MiniKeyPage />)
    const input = screen.getByLabelText('Mini Key')
    await user.click(input)
    await user.paste(WIKI_MINI_KEY)
    await user.type(input, '{Backspace}')
    expect(screen.getByText('Invalid')).toBeInTheDocument()
    expect(screen.getAllByText(/got 29/).length).toBeGreaterThan(0)
    expect(screen.queryByTestId('mini-private-key')).not.toBeInTheDocument()
  })

  it('shows which rule failed', async () => {
    const { user } = renderWithTheme(<MiniKeyPage />)
    await user.click(screen.getByLabelText('Mini Key'))
    await user.paste(WIKI_MINI_KEY.slice(0, -1) + 'z')
    expect(screen.getByText(/✓ Starts with 'S'/)).toBeInTheDocument()
    expect(screen.getByText(/✗ SHA256\(minikey \+ '\?'\) begins with 0x00/)).toBeInTheDocument()
  })

  it('generates a valid mini key', async () => {
    const { user } = renderWithTheme(<MiniKeyPage />)
    await user.click(screen.getByRole('button', { name: 'Generate Random Mini Key' }))
    const value = (screen.getByLabelText('Mini Key') as HTMLInputElement).value
    expect(validateMiniKey(value).valid).toBe(true)
    expect(screen.getByTestId('mini-private-key')).toBeInTheDocument()
  })
})
