import { useState } from 'react'
import { Check, Copy } from '@phosphor-icons/react'
import { Button } from '@/components/ui/button'

interface CopyButtonProps {
  value: string
  label?: string
}

export function CopyButton({ value, label = 'value' }: CopyButtonProps) {
  const [copied, setCopied] = useState(false)

  const copy = () => {
    navigator.clipboard
      ?.writeText(value)
      .then(() => {
        setCopied(true)
        setTimeout(() => setCopied(false), 1500)
      })
      .catch(() => setCopied(false))
  }

  return (
    <Button variant="outline" size="icon" onClick={copy} title={copied ? 'Copied' : 'Copy'} aria-label={`Copy ${label}`} disabled={!value}>
      {copied ? <Check size={16} /> : <Copy size={16} />}
    </Button>
  )
}
