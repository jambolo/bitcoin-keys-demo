import { describe, expect, it } from 'vitest'
import { screen } from '@testing-library/react'
import { PrivateKeyPage } from './PrivateKeyPage'
import { getSharedKey, renderWithTheme, setSharedKey } from '@/test/render'
import { encodeWif } from '@/lib/keys'

const WIKI_KEY = '0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d'
const WIKI_WIF = '5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ'
const WIKI_WIF_COMPRESSED = encodeWif(WIKI_KEY, true)

async function enterHex(user: ReturnType<typeof renderWithTheme>['user'], hex: string) {
  const input = screen.getByLabelText('Private Key (Hex)')
  await user.clear(input)
  if (hex) {
    await user.click(input)
    await user.paste(hex)
  }
}

describe('PrivateKeyPage', () => {
  it('starts with a random key on the first visit', () => {
    renderWithTheme(<PrivateKeyPage />)
    expect((screen.getByLabelText('Private Key (Hex)') as HTMLInputElement).value).toMatch(/^[0-9a-f]{64}$/)
    expect(getSharedKey()).toMatch(/^[KL]/)
  })

  it('shows both WIF encodings with their steps', async () => {
    const { user } = renderWithTheme(<PrivateKeyPage />)
    await enterHex(user, WIKI_KEY)
    expect(screen.getByTestId('wif-uncompressed')).toHaveTextContent(WIKI_WIF)
    expect(screen.getByTestId('wif-compressed')).toHaveTextContent(WIKI_WIF_COMPRESSED)
    expect(screen.getByText('507a5b8d')).toBeInTheDocument()
    expect(screen.getByText('507a5b8dfed0fc6fe8801743720cedec06aa5c6fca72b07c49964492fb98a714')).toBeInTheDocument()
    expect(screen.getAllByRole('img', { name: /QR code/ }).length).toBeGreaterThan(0)
  })

  it('updates the decoding and validation inputs when the key changes', async () => {
    const { user } = renderWithTheme(<PrivateKeyPage />)
    await enterHex(user, WIKI_KEY)
    expect(screen.getByLabelText('WIF Private Key')).toHaveValue(WIKI_WIF_COMPRESSED)
    expect(screen.getByLabelText('String to Validate')).toHaveValue(WIKI_WIF_COMPRESSED)
    expect(screen.getByTestId('decoded-private-key')).toHaveTextContent(WIKI_KEY)
    expect(screen.getByText('Valid')).toBeInTheDocument()
    expect(getSharedKey()).toBe(WIKI_WIF_COMPRESSED)
  })

  it('reports invalid hex and clears the derived fields', async () => {
    const { user } = renderWithTheme(<PrivateKeyPage />)
    await enterHex(user, 'xyz')
    expect(screen.getByText(/Only hexadecimal characters/)).toBeInTheDocument()
    expect(screen.queryByTestId('wif-compressed')).not.toBeInTheDocument()
    expect(screen.getByLabelText('WIF Private Key')).toHaveValue('')
    expect(getSharedKey()).toBe('')
  })

  it('reports an out-of-range key', async () => {
    const { user } = renderWithTheme(<PrivateKeyPage />)
    await enterHex(user, '0'.repeat(64))
    expect(screen.getByText(/Out of range/)).toBeInTheDocument()
  })

  it('stays empty when cleared', async () => {
    const { user, unmount } = renderWithTheme(<PrivateKeyPage />)
    await enterHex(user, '')
    expect(screen.getByLabelText('Private Key (Hex)')).toHaveValue('')
    unmount()
    renderWithTheme(<PrivateKeyPage />)
    expect(screen.getByLabelText('Private Key (Hex)')).toHaveValue('')
  })

  it('decodes a user-entered WIF and keeps it until the key changes', async () => {
    const { user } = renderWithTheme(<PrivateKeyPage />)
    await enterHex(user, WIKI_KEY)
    const decodeInput = screen.getByLabelText('WIF Private Key')
    await user.clear(decodeInput)
    await user.paste(WIKI_WIF)
    expect(screen.getByText('Uncompressed (none)')).toBeInTheDocument()
    expect(screen.getByText('Checksum valid')).toBeInTheDocument()

    await user.clear(decodeInput)
    await user.paste(WIKI_WIF.slice(0, -1) + 'K')
    expect(screen.getByText(/Checksum mismatch/)).toBeInTheDocument()
    expect(screen.getByText('Checksum invalid')).toBeInTheDocument()

    await enterHex(user, '0000000000000000000000000000000000000000000000000000000000000001')
    expect(decodeInput).toHaveValue('KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn')
  })

  it('validates arbitrary strings', async () => {
    const { user } = renderWithTheme(<PrivateKeyPage />)
    const input = screen.getByLabelText('String to Validate')
    await user.clear(input)
    await user.type(input, 'hello')
    expect(screen.getByText('Invalid')).toBeInTheDocument()
    expect(screen.getAllByText(/Base58 alphabet|Invalid length/).length).toBeGreaterThan(0)
  })

  it('generates a new random key', async () => {
    const { user } = renderWithTheme(<PrivateKeyPage />)
    await enterHex(user, WIKI_KEY)
    await user.click(screen.getByRole('button', { name: 'Generate random private key' }))
    expect(screen.getByLabelText('Private Key (Hex)')).not.toHaveValue(WIKI_KEY)
    expect(getSharedKey()).not.toBe(WIKI_WIF_COMPRESSED)
  })

  it('adopts the shared key from another page', () => {
    setSharedKey(WIKI_WIF)
    renderWithTheme(<PrivateKeyPage />)
    expect(screen.getByLabelText('Private Key (Hex)')).toHaveValue(WIKI_KEY)
    expect(screen.getByLabelText('WIF Private Key')).toHaveValue(WIKI_WIF)
  })

  it('copies the WIF to the clipboard', async () => {
    const { user } = renderWithTheme(<PrivateKeyPage />)
    await enterHex(user, WIKI_KEY)
    await user.click(screen.getByRole('button', { name: 'Copy Final: Base58 Encoded WIF (Uncompressed)' }))
    expect(await navigator.clipboard.readText()).toBe(WIKI_WIF)
  })
})
