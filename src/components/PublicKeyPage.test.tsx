import { describe, expect, it } from 'vitest'
import { screen } from '@testing-library/react'
import { PublicKeyPage } from './PublicKeyPage'
import { getSharedKey, renderWithTheme, setSharedKey } from '@/test/render'

const BIP84_WIF = 'KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d'
const BIP84_PUBKEY = '0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c'
const KEY_ONE_UNCOMPRESSED_WIF = '5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf'
const G_UNCOMPRESSED =
  '0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8'

describe('PublicKeyPage', () => {
  it('derives the public key from the shared key', () => {
    setSharedKey(BIP84_WIF)
    renderWithTheme(<PublicKeyPage />)
    expect(screen.getByLabelText('Private Key (WIF)')).toHaveValue(BIP84_WIF)
    expect(screen.getByTestId('derived-public-key')).toHaveTextContent(BIP84_PUBKEY)
    expect(screen.getAllByText('Compressed').length).toBeGreaterThan(0)
    expect(screen.getByText(/Prefix 03: Compressed, odd y-coordinate/)).toBeInTheDocument()
  })

  it('populates and validates the public key', () => {
    setSharedKey(BIP84_WIF)
    renderWithTheme(<PublicKeyPage />)
    expect(screen.getByLabelText('Public Key (Hex)')).toHaveValue(BIP84_PUBKEY)
    expect(screen.getByText('Valid')).toBeInTheDocument()
    expect(screen.getByText('Populated from the derived public key above')).toBeInTheDocument()
  })

  it('detects an uncompressed WIF and updates the derived fields', async () => {
    setSharedKey(BIP84_WIF)
    const { user } = renderWithTheme(<PublicKeyPage />)
    const input = screen.getByLabelText('Private Key (WIF)')
    await user.clear(input)
    await user.paste(KEY_ONE_UNCOMPRESSED_WIF)
    expect(screen.getByTestId('derived-public-key')).toHaveTextContent(G_UNCOMPRESSED)
    expect(screen.getAllByText('Uncompressed').length).toBeGreaterThan(0)
    expect(screen.getByLabelText('Public Key (Hex)')).toHaveValue(G_UNCOMPRESSED)
    expect(getSharedKey()).toBe(KEY_ONE_UNCOMPRESSED_WIF)
  })

  it('reports an invalid WIF and clears the derived fields', async () => {
    setSharedKey(BIP84_WIF)
    const { user } = renderWithTheme(<PublicKeyPage />)
    const input = screen.getByLabelText('Private Key (WIF)')
    await user.type(input, '0')
    expect(screen.getByText(/Base58 alphabet/)).toBeInTheDocument()
    expect(screen.queryByTestId('derived-public-key')).not.toBeInTheDocument()
    expect(screen.getByLabelText('Public Key (Hex)')).toHaveValue('')
  })

  it('rejects an off-curve public key', async () => {
    setSharedKey(BIP84_WIF)
    const { user } = renderWithTheme(<PublicKeyPage />)
    const input = screen.getByLabelText('Public Key (Hex)')
    await user.clear(input)
    await user.paste('02' + 'ff'.repeat(32))
    expect(screen.getByText('Invalid')).toBeInTheDocument()
    expect(screen.getByText('Not a point on the secp256k1 curve')).toBeInTheDocument()
  })

  it('shows format details for a valid uncompressed key', async () => {
    setSharedKey(BIP84_WIF)
    const { user } = renderWithTheme(<PublicKeyPage />)
    const input = screen.getByLabelText('Public Key (Hex)')
    await user.clear(input)
    await user.paste(G_UNCOMPRESSED)
    expect(screen.getByText(/130 characters \(65 bytes\)/)).toBeInTheDocument()
  })

  it('generates a random key', async () => {
    setSharedKey(BIP84_WIF)
    const { user } = renderWithTheme(<PublicKeyPage />)
    await user.click(screen.getByRole('button', { name: 'Generate random private key' }))
    expect(screen.getByLabelText('Private Key (WIF)')).not.toHaveValue(BIP84_WIF)
    expect(getSharedKey()).not.toBe(BIP84_WIF)
  })
})
