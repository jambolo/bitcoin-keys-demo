import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { ErrorBoundary } from 'react-error-boundary'
import { CssBaseline, ThemeProvider } from '@mui/material'
import '@fontsource-variable/inter'
import '@fontsource-variable/jetbrains-mono'

import App from './App'
import { ErrorFallback } from './ErrorFallback'
import { removeLegacyStorage } from './hooks/storage'
import { theme } from './theme'

removeLegacyStorage()

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <ThemeProvider theme={theme}>
      <CssBaseline />
      <ErrorBoundary FallbackComponent={ErrorFallback}>
        <App />
      </ErrorBoundary>
    </ThemeProvider>
  </StrictMode>,
)
