import type { ReactNode } from 'react'
import { Box, Stack, Typography } from '@mui/material'
import { CopyButton } from '@/components/CopyButton'

interface CodeValueProps {
  label?: ReactNode
  value: string
  copyable?: boolean
  highlight?: boolean
  caption?: ReactNode
  testId?: string
}

// Labeled monospace value with an optional copy button
export function CodeValue({ label, value, copyable = false, highlight = false, caption, testId }: CodeValueProps) {
  const text = typeof label === 'string' ? label : 'value'
  return (
    <Stack spacing={0.5} sx={{ minWidth: 0, flex: 1 }}>
      {label && <FieldCaption>{label}</FieldCaption>}
      <Stack direction="row" spacing={1} sx={{ alignItems: 'flex-start' }}>
        <Box
          component="code"
          data-testid={testId}
          sx={{
            flex: 1,
            display: 'block',
            p: highlight ? 1.5 : 1,
            bgcolor: 'grey.100',
            borderRadius: 1,
            fontFamily: 'var(--font-mono)',
            fontSize: '0.75rem',
            wordBreak: 'break-all',
            border: highlight ? '1px solid' : 'none',
            borderColor: 'primary.light',
            minHeight: '1.5em',
          }}
        >
          {value}
        </Box>
        {copyable && <CopyButton value={value} label={text} />}
      </Stack>
      {caption && (
        <Typography variant="caption" color="text.secondary">
          {caption}
        </Typography>
      )}
    </Stack>
  )
}

// Uppercase label used above values (PRD: labels are medium, uppercase, tracked)
export function FieldCaption({ children }: { children: ReactNode }) {
  return (
    <Typography variant="caption" color="text.secondary" sx={{ textTransform: 'uppercase', letterSpacing: 1, fontWeight: 500 }}>
      {children}
    </Typography>
  )
}
