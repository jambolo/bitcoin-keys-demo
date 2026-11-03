import { describe, expect, it } from 'vitest'
import { screen } from '@testing-library/react'
import { AddressPage } from './AddressPage'
import { getSharedKey, renderWithTheme, setSharedKey } from '@/test/render'
import { addressesFromPublicKey, p2pkhAddress } from '@/lib/address'
import { hexToBytes } from '@/lib/hash'

const KEY_ONE = '0000000000000000000000000000000000000000000000000000000000000001'
const WIF_ONE = 'KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn'
const G = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'
const G_HASH = '751e76e8199196d454941c45d1b3a323f1433bd6'
const G_P2TR = addressesFromPublicKey(G).find((a) => a.type === 'p2tr')!.address!
const BIP84_PUBKEY = '0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c'

type User = ReturnType<typeof renderWithTheme>['user']

async function replace(user: User, label: string, value: string) {
  const input = screen.getByLabelText(label)
  if (!value) return user.clear(input)
  // Paste over the selection: a single change, like a real paste
  await user.tripleClick(input)
  await user.paste(value)
}

describe('AddressPage', () => {
  it('derives every field and address from the shared key', () => {
    setSharedKey(WIF_ONE)
    renderWithTheme(<AddressPage />)
    expect(screen.getByLabelText('Private Key (WIF)')).toHaveValue(WIF_ONE)
    expect(screen.getByLabelText('Private Key (Hex)')).toHaveValue(KEY_ONE)
    expect(screen.getByLabelText('Public Key (Hex)')).toHaveValue(G)
    expect(screen.getByLabelText('Public Key Hash (Hex)')).toHaveValue(G_HASH)
    expect(screen.getByLabelText('P2PKH (Legacy)')).toHaveValue('1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH')
    expect(screen.getByLabelText('P2WPKH (Native SegWit)')).toHaveValue('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4')
    expect(screen.getByLabelText('P2TR (Taproot)')).toHaveValue(G_P2TR)
    expect(screen.getByLabelText('Address to Validate')).toHaveValue(G_P2TR)
    expect(screen.getByText('P2TR (Taproot), mainnet')).toBeInTheDocument()
  })

  it('derives everything from a hex key', async () => {
    setSharedKey('')
    const { user } = renderWithTheme(<AddressPage />)
    await replace(user, 'Private Key (Hex)', KEY_ONE)
    expect(screen.getByLabelText('Private Key (WIF)')).toHaveValue(WIF_ONE)
    expect(screen.getByLabelText('Public Key (Hex)')).toHaveValue(G)
    expect(getSharedKey()).toBe(WIF_ONE)
  })

  it('clears the private key when an unrelated public key is entered', async () => {
    setSharedKey(WIF_ONE)
    const { user } = renderWithTheme(<AddressPage />)
    await replace(user, 'Public Key (Hex)', BIP84_PUBKEY)
    expect(screen.getByLabelText('Private Key (WIF)')).toHaveValue('')
    expect(screen.getByLabelText('Private Key (Hex)')).toHaveValue('')
    expect(screen.getByLabelText('Public Key Hash (Hex)')).toHaveValue('c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2')
    expect(screen.getByLabelText('P2WPKH (Native SegWit)')).toHaveValue('bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu')
    expect(getSharedKey()).toBe(WIF_ONE)
  })

  it('derives hash-only addresses and explains the missing Taproot address', async () => {
    setSharedKey(WIF_ONE)
    const { user } = renderWithTheme(<AddressPage />)
    await replace(user, 'Public Key Hash (Hex)', G_HASH.toUpperCase())
    expect(screen.getByLabelText('Public Key (Hex)')).toHaveValue(G)
    await replace(user, 'Public Key Hash (Hex)', 'c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2')
    expect(screen.getByLabelText('Public Key (Hex)')).toHaveValue('')
    expect(screen.getByText(/Generated Addresses \(from the public key hash\)/)).toBeInTheDocument()
    expect(screen.getByText(/N\/A: Requires the public key/)).toBeInTheDocument()
    expect(screen.getByLabelText('Address to Validate')).toHaveValue(p2pkhAddress(hexToBytes('c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2')))
  })

  it('reports invalid inputs', async () => {
    setSharedKey(WIF_ONE)
    const { user } = renderWithTheme(<AddressPage />)
    await replace(user, 'Private Key (Hex)', 'abc')
    expect(screen.getByText(/Must be 64 hex characters/)).toBeInTheDocument()
    expect(screen.getByLabelText('Public Key (Hex)')).toHaveValue('')
    expect(screen.queryByText(/Generated Addresses/)).not.toBeInTheDocument()
    expect(getSharedKey()).toBe('')
  })

  it('marks SegWit unavailable for an uncompressed key', async () => {
    setSharedKey('5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf')
    renderWithTheme(<AddressPage />)
    expect(screen.getByLabelText('P2PKH (Legacy)')).toHaveValue('1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm')
    expect(screen.getAllByText(/N\/A: SegWit requires a compressed public key/)).toHaveLength(2)
  })

  it('decodes addresses', async () => {
    setSharedKey(WIF_ONE)
    const { user } = renderWithTheme(<AddressPage />)
    await replace(user, 'Bitcoin Address', '1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH')
    expect(screen.getByTestId('decoded-payload')).toHaveTextContent(G_HASH)
    expect(screen.getByText('Base58Check, version byte 0x00')).toBeInTheDocument()

    await replace(user, 'Bitcoin Address', 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr')
    expect(screen.getByText('bech32m, witness version 1')).toBeInTheDocument()
    expect(screen.getByTestId('decoded-payload')).toHaveTextContent('a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c')

    await replace(user, 'Bitcoin Address', 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh')
    expect(screen.getByText(/requires bech32/)).toBeInTheDocument()
  })

  it('validates a user-entered address until the addresses change', async () => {
    setSharedKey(WIF_ONE)
    const { user } = renderWithTheme(<AddressPage />)
    await replace(user, 'Address to Validate', '1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMJ')
    expect(screen.getByText(/Checksum mismatch/)).toBeInTheDocument()
    await replace(user, 'Public Key (Hex)', BIP84_PUBKEY)
    expect((screen.getByLabelText('Address to Validate') as HTMLInputElement).value).toMatch(/^bc1p/)
  })

  it('generates a random key', async () => {
    setSharedKey(WIF_ONE)
    const { user } = renderWithTheme(<AddressPage />)
    await user.click(screen.getByRole('button', { name: /Random/ }))
    expect(screen.getByLabelText('Private Key (WIF)')).not.toHaveValue(WIF_ONE)
    expect(getSharedKey()).not.toBe(WIF_ONE)
  })
})
