import { Alert, AlertTitle, Box, Container } from '@mui/material'
import { ArrowsClockwise } from '@phosphor-icons/react'
import { Button } from '@/components/ui/button'

interface ErrorFallbackProps {
  error: unknown
  resetErrorBoundary: () => void
}

export function ErrorFallback({ error, resetErrorBoundary }: ErrorFallbackProps) {
  return (
    <Container maxWidth="sm" sx={{ minHeight: '100vh', display: 'flex', alignItems: 'center' }}>
      <Box sx={{ width: '100%' }}>
        <Alert severity="error" sx={{ mb: 3 }}>
          <AlertTitle>The application encountered an unexpected error</AlertTitle>
          <Box component="pre" sx={{ m: 0, fontFamily: 'var(--font-mono)', fontSize: '0.75rem', whiteSpace: 'pre-wrap', maxHeight: 160, overflow: 'auto' }}>
            {error instanceof Error ? error.message : String(error)}
          </Box>
        </Alert>
        <Button onClick={resetErrorBoundary} variant="outline" fullWidth startIcon={<ArrowsClockwise />}>
          Try Again
        </Button>
      </Box>
    </Container>
  )
}
