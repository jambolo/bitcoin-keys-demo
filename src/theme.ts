import { createTheme } from '@mui/material'

// PRD palette, converted from oklch to sRGB hex
const PRIMARY_BLUE = '#005b9f' // oklch(0.45 0.15 240)
const ACCENT_ORANGE = '#d86d38' // oklch(0.65 0.15 45)
const LIGHT_GRAY = '#e3f1fb' // oklch(0.95 0.02 240)
const MEDIUM_GRAY = '#83a3bb' // oklch(0.7 0.05 240)
const TEXT_DARK = '#0e171e' // oklch(0.2 0.02 240)

const MONOSPACE = "'JetBrains Mono Variable', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"

export const theme = createTheme({
  palette: {
    mode: 'light',
    primary: { main: PRIMARY_BLUE },
    secondary: { main: ACCENT_ORANGE },
    text: { primary: TEXT_DARK },
    divider: MEDIUM_GRAY,
    background: { default: '#ffffff', paper: '#ffffff' },
    grey: { 100: LIGHT_GRAY },
  },
  shape: { borderRadius: 8 },
  typography: {
    fontFamily: "'Inter Variable', ui-sans-serif, system-ui, sans-serif",
    fontSize: 14,
    h1: { fontWeight: 700, fontSize: '1.75rem', letterSpacing: '-0.01em' },
    h3: { fontWeight: 700, fontSize: '1.75rem', letterSpacing: '-0.01em' },
    h4: { fontWeight: 700, fontSize: '1.75rem', letterSpacing: '-0.01em' },
    h6: { fontWeight: 600, fontSize: '1.25rem' },
    body2: { lineHeight: 1.6 },
  },
  components: {
    MuiCssBaseline: {
      styleOverrides: {
        ':root': { '--font-mono': MONOSPACE },
        'code, pre': { fontFamily: MONOSPACE },
      },
    },
    MuiInputBase: {
      styleOverrides: {
        input: { fontFamily: 'inherit' },
      },
    },
  },
})
