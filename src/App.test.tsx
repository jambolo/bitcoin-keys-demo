import { describe, expect, it } from 'vitest'
import { screen, waitForElementToBeRemoved } from '@testing-library/react'
import App from './App'
import { getSharedKey, renderWithTheme } from '@/test/render'

const KEY_ONE = '0000000000000000000000000000000000000000000000000000000000000001'
const WIF_ONE = 'KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn'
const KEY_TWO = '0000000000000000000000000000000000000000000000000000000000000002'

type User = ReturnType<typeof renderWithTheme>['user']

async function replace(user: User, label: string, value: string) {
  const input = screen.getByLabelText(label)
  if (!value) return user.clear(input)
  await user.tripleClick(input)
  await user.paste(value)
}

// Pages are lazy-loaded; wait for the loading indicator to go away
async function pageLoaded() {
  const spinner = screen.queryByRole('progressbar', { name: 'Loading page' })
  if (spinner) await waitForElementToBeRemoved(spinner)
}

async function renderApp() {
  const result = renderWithTheme(<App />)
  await pageLoaded()
  return result
}

async function openTab(user: User, name: string) {
  await user.click(screen.getByRole('tab', { name }))
  await pageLoaded()
}

describe('App', () => {
  it('renders every tab', async () => {
    const { user } = await renderApp()
    expect(screen.getByRole('heading', { level: 1, name: 'Bitcoin Address and Keys Demo' })).toBeInTheDocument()
    for (const [tab, heading] of [
      ['Public Key', 'Public Key'],
      ['Address', 'Address Derivation'],
      ['Mini Key', 'Mini Key'],
      ['Seed Phrase', 'Seed Phrase'],
      ['Private Key', 'Private Key'],
    ]) {
      await openTab(user, tab)
      expect(screen.getAllByRole('heading', { name: new RegExp(heading) }).length).toBeGreaterThan(0)
    }
  })

  it('shares the key from the Private Key page with the other pages', async () => {
    const { user } = await renderApp()
    await replace(user, 'Private Key (Hex)', KEY_ONE)

    await openTab(user, 'Public Key')
    expect(screen.getByLabelText('Private Key (WIF)')).toHaveValue(WIF_ONE)
    expect(screen.getByTestId('derived-public-key')).toHaveTextContent('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798')

    await openTab(user, 'Address')
    expect(screen.getByLabelText('Private Key (Hex)')).toHaveValue(KEY_ONE)
    expect(screen.getByLabelText('P2PKH (Legacy)')).toHaveValue('1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH')
  })

  it('updates the Private Key page when the key changes on the Address page', async () => {
    const { user } = await renderApp()
    await replace(user, 'Private Key (Hex)', KEY_ONE)
    await openTab(user, 'Address')
    await replace(user, 'Private Key (Hex)', KEY_TWO)

    await openTab(user, 'Private Key')
    expect(screen.getByLabelText('Private Key (Hex)')).toHaveValue(KEY_TWO)
    expect(screen.getByLabelText('WIF Private Key')).toHaveValue(getSharedKey())
  })

  it('keeps local edits on a page until the shared key changes', async () => {
    const { user } = await renderApp()
    await replace(user, 'Private Key (Hex)', KEY_ONE)
    await openTab(user, 'Address')
    await replace(user, 'Address to Validate', 'my address')
    await openTab(user, 'Private Key')
    await openTab(user, 'Address')
    expect(screen.getByLabelText('Address to Validate')).toHaveValue('my address')

    await openTab(user, 'Private Key')
    await replace(user, 'Private Key (Hex)', KEY_TWO)
    await openTab(user, 'Address')
    expect((screen.getByLabelText('Address to Validate') as HTMLInputElement).value).toMatch(/^bc1p/)
  })

  it('keeps a cleared key cleared across pages', async () => {
    const { user } = await renderApp()
    await replace(user, 'Private Key (Hex)', '')
    await openTab(user, 'Public Key')
    expect(screen.getByLabelText('Private Key (WIF)')).toHaveValue('')
    await openTab(user, 'Private Key')
    expect(screen.getByLabelText('Private Key (Hex)')).toHaveValue('')
    expect(getSharedKey()).toBe('')
  })
})
