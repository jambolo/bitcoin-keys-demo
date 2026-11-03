import { Divider, type DividerProps } from '@mui/material'

function Separator({ orientation = 'horizontal', sx, ...props }: DividerProps) {
  return <Divider {...props} orientation={orientation} sx={{ my: orientation === 'horizontal' ? 1 : 0, ...(sx as object) }} />
}

export { Separator }
