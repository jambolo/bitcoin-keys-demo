import type { ReactElement } from 'react'
import { render } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { ThemeProvider } from '@mui/material'
import { theme } from '@/theme'
import { SHARED_KEY_STORAGE_KEY } from '@/hooks/useSharedKey'

export function renderWithTheme(ui: ReactElement) {
  const user = userEvent.setup()
  return { user, ...render(<ThemeProvider theme={theme}>{ui}</ThemeProvider>) }
}

export function setSharedKey(wif: string) {
  localStorage.setItem(SHARED_KEY_STORAGE_KEY, JSON.stringify(wif))
}

export function getSharedKey(): string | null {
  const raw = localStorage.getItem(SHARED_KEY_STORAGE_KEY)
  return raw === null ? null : (JSON.parse(raw) as string)
}
