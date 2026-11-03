import { useEffect, useState } from 'react'
import { Box, Typography } from '@mui/material'
import QRCode from 'qrcode'
import { Card, CardContent } from '@/components/ui/card'

interface QRCodeDisplayProps {
  value: string
  title: string
  size?: number
}

export function QRCodeDisplay({ value, title, size = 120 }: QRCodeDisplayProps) {
  const [svg, setSvg] = useState<{ value: string; markup: string } | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!value) return
    let cancelled = false
    QRCode.toString(value, { type: 'svg', margin: 1, errorCorrectionLevel: 'M' })
      .then((markup) => {
        if (!cancelled) {
          setSvg({ value, markup })
          setError(null)
        }
      })
      .catch((e: unknown) => {
        if (!cancelled) setError(e instanceof Error ? e.message : String(e))
      })
    return () => {
      cancelled = true
    }
  }, [value])

  if (!value) return null

  const current = svg?.value === value ? svg.markup : null
  return (
    <Card variant="outlined" sx={{ width: 'fit-content', flexShrink: 0 }}>
      <CardContent sx={{ p: 1, '&:last-child': { pb: 1 } }}>
        <Typography variant="caption" component="div" sx={{ textAlign: 'center', mb: 0.5, fontWeight: 500 }}>
          {title}
        </Typography>
        {error ? (
          <Typography variant="caption" color="error" sx={{ display: 'block', maxWidth: size }}>
            QR code unavailable: {error}
          </Typography>
        ) : (
          <Box sx={{ width: size, height: size }}>
            {current && (
              <img
                src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(current)}`}
                alt={`QR code: ${title}`}
                width={size}
                height={size}
              />
            )}
          </Box>
        )}
      </CardContent>
    </Card>
  )
}
