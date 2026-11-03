import { describe, expect, it } from 'vitest'
import { screen, within } from '@testing-library/react'
import { SeedPage } from './SeedPage'
import { renderWithTheme } from '@/test/render'
import { validateMnemonic } from '@/lib/bip39'

const ABANDON_ABOUT = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'
const TREZOR_SEED =
  'c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04'

type User = ReturnType<typeof renderWithTheme>['user']

async function enterPhrase(user: User, phrase: string) {
  await user.click(screen.getByLabelText('Seed Phrase (Mnemonic)'))
  await user.paste(phrase)
}

describe('SeedPage', () => {
  it('analyzes and derives a valid phrase', async () => {
    const { user } = renderWithTheme(<SeedPage />)
    await enterPhrase(user, ABANDON_ABOUT)
    expect(screen.getByText('Valid BIP-39')).toBeInTheDocument()
    expect(screen.getByText('128 bits')).toBeInTheDocument()
    expect(screen.getByText('4 bits')).toBeInTheDocument()
    expect(await screen.findByTestId('root-key')).toHaveTextContent(
      'xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu',
    )
    expect(screen.getAllByTestId('derived-address')[0]).toHaveTextContent('bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr')
    expect(screen.getByText(/zprvAdG4iTXWBoARxkkzNpNh8r6Qag3irQB8PzEMkAFeTRXxHpbF9z4QgEvBRmfvqWvGp42t42nvgGpNgYSJA9iefm1yYNZKEm7z6qUWCroSQnE/)).toBeInTheDocument()
  })

  it('updates the seed when the phrase extension changes', async () => {
    const { user } = renderWithTheme(<SeedPage />)
    await enterPhrase(user, ABANDON_ABOUT)
    await user.click(screen.getByLabelText('Phrase Extension (Optional)'))
    await user.paste('TREZOR')
    expect(await screen.findByText(TREZOR_SEED)).toBeInTheDocument()
  })

  it('updates the derived addresses when the path changes and reports invalid paths', async () => {
    const { user } = renderWithTheme(<SeedPage />)
    await enterPhrase(user, ABANDON_ABOUT)
    const path = await screen.findByLabelText('Derivation Path (up to account level)')
    await user.tripleClick(path)
    await user.paste("m/84'/0'/0'")
    expect(await screen.findByText('bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu')).toBeInTheDocument()
    expect(screen.getByText('Addresses: P2WPKH (Native SegWit)')).toBeInTheDocument()

    await user.type(path, 'x')
    expect(await screen.findByText(/Invalid path segment/)).toBeInTheDocument()
    expect(screen.queryAllByTestId('derived-address')).toHaveLength(0)
  })

  it('reports invalid phrases but still derives keys', async () => {
    const { user } = renderWithTheme(<SeedPage />)
    await enterPhrase(user, ABANDON_ABOUT.replace('about', 'abandon'))
    expect(screen.getByText('Invalid BIP-39')).toBeInTheDocument()
    expect(screen.getByText(/Checksum mismatch/)).toBeInTheDocument()
    expect(await screen.findByTestId('master-seed')).toBeInTheDocument()
  })

  it('clears every output when the phrase is cleared', async () => {
    const { user } = renderWithTheme(<SeedPage />)
    await enterPhrase(user, ABANDON_ABOUT)
    await screen.findByTestId('master-seed')
    await user.clear(screen.getByLabelText('Seed Phrase (Mnemonic)'))
    expect(screen.queryByTestId('master-seed')).not.toBeInTheDocument()
    expect(screen.queryByText('Phrase Analysis')).not.toBeInTheDocument()
  })

  it('generates a phrase with the selected word count', async () => {
    const { user } = renderWithTheme(<SeedPage />)
    await user.click(screen.getByRole('combobox', { name: 'Word count' }))
    await user.click(within(screen.getByRole('listbox')).getByText('24'))
    await user.click(screen.getByRole('button', { name: 'Generate random seed phrase' }))
    const phrase = (screen.getByLabelText('Seed Phrase (Mnemonic)') as HTMLTextAreaElement).value
    expect(phrase.split(' ')).toHaveLength(24)
    expect(validateMnemonic(phrase)).toBe(true)
    expect(screen.getByText('256 bits')).toBeInTheDocument()
  })
})
