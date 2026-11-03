import { Component, type ErrorInfo, type ReactNode } from 'react'
import { Alert, AlertTitle, Box } from '@mui/material'

interface Props {
  children: ReactNode
  fallbackTitle?: string
}

interface State {
  error?: Error
}

// Isolates a page so an unexpected error does not take down the other tabs
export class BitcoinErrorBoundary extends Component<Props, State> {
  state: State = {}

  static getDerivedStateFromError(error: Error): State {
    return { error }
  }

  componentDidCatch(error: Error, errorInfo: ErrorInfo) {
    console.error('Page error:', error, errorInfo.componentStack)
  }

  render() {
    if (!this.state.error) return this.props.children
    return (
      <Alert severity="error" variant="outlined">
        <AlertTitle>{this.props.fallbackTitle ?? 'Component Error'}</AlertTitle>
        This section encountered an error and cannot be displayed. Switch tabs or reload the page to try again.
        <Box component="pre" sx={{ mt: 1, mb: 0, fontFamily: 'var(--font-mono)', fontSize: '0.75rem', whiteSpace: 'pre-wrap' }}>
          {this.state.error.message}
        </Box>
      </Alert>
    )
  }
}
