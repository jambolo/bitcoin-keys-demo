import type { ReactNode } from 'react'
import { Chip, type ChipProps } from '@mui/material'

type BadgeVariant = 'default' | 'secondary' | 'destructive' | 'outline' | 'success'

type BadgeProps = Omit<ChipProps, 'label' | 'variant' | 'color' | 'children'> & {
  children: ReactNode
  variant?: BadgeVariant
}

const colorMap: Record<BadgeVariant, ChipProps['color']> = {
  default: 'primary',
  secondary: 'default',
  destructive: 'error',
  outline: 'primary',
  success: 'success',
}

function Badge({ children, variant = 'default', sx, ...props }: BadgeProps) {
  return (
    <Chip
      {...props}
      label={children}
      size="small"
      color={colorMap[variant]}
      variant={variant === 'outline' ? 'outlined' : 'filled'}
      sx={{ height: 22, borderRadius: 1.5, ...(sx as object) }}
    />
  )
}

export { Badge }
