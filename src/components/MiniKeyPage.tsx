import { Alert, Box, Paper, Stack, Typography } from '@mui/material'
import { ArrowRight, Shuffle, Sparkle } from '@phosphor-icons/react'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { Separator } from '@/components/ui/separator'
import { CodeValue, FieldCaption } from '@/components/CodeValue'
import { QRCodeDisplay } from '@/components/QRCodeDisplay'
import { usePersistentKV } from '@/hooks/usePersistentKV'
import { generateMiniKey, MINI_KEY_LENGTH } from '@/lib/mini-key'
import { miniKeyView } from '@/state/miniKey'

const stepBadge = {
  fontFamily: 'var(--font-mono)',
  fontSize: '0.75rem',
  bgcolor: 'primary.50',
  px: 1,
  py: 0.5,
  borderRadius: 1,
  border: '1px solid',
  borderColor: 'primary.200',
  whiteSpace: 'nowrap',
}

export function MiniKeyPage() {
  const [miniKey, setMiniKey] = usePersistentKV('v2:mini-key', '')
  const { validation, derivation } = miniKeyView(miniKey)
  const generate = () => setMiniKey(generateMiniKey())

  return (
    <Stack spacing={4}>
      <Box sx={{ textAlign: 'center' }}>
        <Typography variant="h4" component="h2" sx={{ fontWeight: 700, mb: 1 }}>
          Mini Key
        </Typography>
        <Typography color="text.secondary">Demonstrates Bitcoin mini private key generation, validation and key derivation.</Typography>
      </Box>

      {/* Mini Key Generation Section */}
      <Card>
        <CardHeader>
          <CardTitle sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
            <Sparkle />
            Mini Key Generation
          </CardTitle>
          <CardDescription>Generate a valid 30-character Bitcoin mini key that passes all validation checks</CardDescription>
        </CardHeader>
        <CardContent>
          <Stack spacing={3}>
            <Box sx={{ textAlign: 'center' }}>
              <Button onClick={generate} size="lg" fullWidth startIcon={<Sparkle size={16} />}>
                Generate Random Mini Key
              </Button>
              <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 1 }}>
                Creates a cryptographically valid mini key and populates the derivation section below
              </Typography>
            </Box>

            {miniKey && (
              <Stack direction="row" spacing={2} sx={{ alignItems: 'flex-start' }}>
                <CodeValue
                  label="Current Mini Key"
                  value={miniKey}
                  copyable
                  highlight
                  caption="Also shown in the derivation section below"
                />
                <QRCodeDisplay value={miniKey} title="Mini Key" size={100} />
              </Stack>
            )}

            <Alert severity="info">
              <Typography variant="subtitle2" sx={{ mb: 0.5 }}>
                Mini Key Format Requirements
              </Typography>
              <Typography variant="body2">• Exactly 30 characters long (22 for legacy Casascius Series 1 keys)</Typography>
              <Typography variant="body2">• Must start with the character &apos;S&apos;</Typography>
              <Typography variant="body2">• All characters must be from the Base58 alphabet</Typography>
              <Typography variant="body2">• Must pass the typo check: SHA256(minikey + &apos;?&apos;) begins with 0x00</Typography>
            </Alert>
          </Stack>
        </CardContent>
      </Card>

      {/* Mini Key Derivation Section */}
      <Card>
        <CardHeader>
          <CardTitle sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
            <ArrowRight />
            Mini Key Private Key Derivation
          </CardTitle>
          <CardDescription>Enter or use the generated mini key above to derive the private key</CardDescription>
        </CardHeader>
        <CardContent>
          <Stack spacing={3}>
            <Stack spacing={1}>
              <Label htmlFor="mini-key-input">Mini Key</Label>
              <Stack direction="row" spacing={1} sx={{ alignItems: 'flex-start' }}>
                <Input
                  id="mini-key-input"
                  value={miniKey}
                  onChange={(e) => setMiniKey(e.target.value)}
                  placeholder="30-character mini key starting with 'S' (or use generator above)"
                  error={validation && !validation.valid}
                  helperText={validation?.error}
                  sx={{ '& input': { fontFamily: 'var(--font-mono)', fontSize: '0.875rem' } }}
                  slotProps={{ htmlInput: { maxLength: MINI_KEY_LENGTH } }}
                />
                <Button variant="outline" size="icon" onClick={generate} title="Generate Random" aria-label="Generate random mini key">
                  <Shuffle size={16} />
                </Button>
              </Stack>
            </Stack>

            <Stack spacing={1}>
              <FieldCaption>Validation Status</FieldCaption>
              <Box>
                <Badge variant={!validation ? 'secondary' : validation.valid ? 'success' : 'destructive'}>
                  {!validation ? 'No Input' : validation.valid ? 'Valid' : 'Invalid'}
                </Badge>
              </Box>
            </Stack>

            {validation && (
              <Stack spacing={3}>
                <Separator />

                <Alert severity={validation.valid ? 'success' : 'warning'}>
                  <Typography variant="subtitle2" sx={{ mb: 0.5 }}>
                    Mini Key Validation Rules
                  </Typography>
                  {validation.rules.map((rule) => (
                    <Typography key={rule.id} variant="body2" color={rule.passed ? 'success.main' : 'error.main'}>
                      {rule.passed ? '✓' : '✗'} {rule.description}
                    </Typography>
                  ))}
                  {validation.checkHash && (
                    <Typography variant="caption" component="div" sx={{ mt: 1, fontFamily: 'var(--font-mono)', wordBreak: 'break-all' }}>
                      SHA256(minikey + &apos;?&apos;) = {validation.checkHash}
                    </Typography>
                  )}
                </Alert>

                {derivation && (
                  <Stack spacing={3}>
                    <Separator />
                    <Typography variant="h6">Derived Private Key</Typography>

                    <Paper variant="outlined" sx={{ p: 2 }}>
                      <Typography variant="subtitle2" sx={{ mb: 1.5 }}>
                        Private Key Derivation Process
                      </Typography>
                      <Stack spacing={1.5}>
                        <Stack direction="row" spacing={2} sx={{ alignItems: 'center' }}>
                          <Box component="span" sx={stepBadge}>
                            Step 1
                          </Box>
                          <Typography variant="body2">Take the mini key as ASCII text</Typography>
                        </Stack>
                        <Stack direction="row" spacing={2} sx={{ alignItems: 'center' }}>
                          <Box component="span" sx={stepBadge}>
                            Step 2
                          </Box>
                          <Typography variant="body2">Apply SHA-256 to those bytes</Typography>
                        </Stack>
                        <Stack direction="row" spacing={2} sx={{ alignItems: 'center' }}>
                          <Box component="span" sx={stepBadge}>
                            Step 3
                          </Box>
                          <Typography variant="body2">The 32-byte hash is the private key</Typography>
                        </Stack>
                      </Stack>
                    </Paper>

                    <Stack direction="row" spacing={2} sx={{ alignItems: 'flex-start' }}>
                      <CodeValue
                        label="Private Key (Hex) = SHA256(mini key)"
                        value={derivation.privateKeyHex}
                        copyable
                        testId="mini-private-key"
                      />
                      <QRCodeDisplay value={derivation.privateKeyHex} title="Private Key" size={100} />
                    </Stack>

                    <Stack spacing={1}>
                      <FieldCaption>WIF Formats</FieldCaption>
                      <Stack direction={{ xs: 'column', lg: 'row' }} spacing={2}>
                        <Stack direction="row" spacing={2} sx={{ alignItems: 'flex-start', flex: 1, minWidth: 0 }}>
                          <CodeValue label="Compressed WIF" value={derivation.compressedWif} copyable highlight />
                          <QRCodeDisplay value={derivation.compressedWif} title="Compressed WIF" size={80} />
                        </Stack>
                        <Stack direction="row" spacing={2} sx={{ alignItems: 'flex-start', flex: 1, minWidth: 0 }}>
                          <CodeValue label="Uncompressed WIF" value={derivation.uncompressedWif} copyable highlight />
                          <QRCodeDisplay value={derivation.uncompressedWif} title="Uncompressed WIF" size={80} />
                        </Stack>
                      </Stack>
                    </Stack>

                    <Stack spacing={1}>
                      <FieldCaption>Public Keys</FieldCaption>
                      <Stack direction={{ xs: 'column', lg: 'row' }} spacing={2}>
                        <CodeValue label="Uncompressed" value={derivation.uncompressedPublicKey} copyable />
                        <CodeValue label="Compressed" value={derivation.compressedPublicKey} copyable />
                      </Stack>
                    </Stack>

                    <Stack spacing={1}>
                      <FieldCaption>Addresses</FieldCaption>
                      <Stack direction={{ xs: 'column', lg: 'row' }} spacing={2}>
                        {derivation.addresses.map((entry) => (
                          <Stack direction="row" spacing={2} sx={{ alignItems: 'flex-start', flex: 1, minWidth: 0 }} key={entry.label}>
                            <CodeValue label={entry.label} value={entry.address} copyable highlight />
                            <QRCodeDisplay value={entry.address} title="Address" size={80} />
                          </Stack>
                        ))}
                      </Stack>
                    </Stack>
                  </Stack>
                )}
              </Stack>
            )}

            <Alert severity="warning">
              <Typography variant="subtitle2" sx={{ mb: 0.5 }}>
                About Bitcoin Mini Keys
              </Typography>
              <Typography variant="body2" sx={{ mb: 1 }}>
                Mini keys are a compact way to represent Bitcoin private keys, historically used by some applications like Casascius
                physical bitcoins. They are 30 characters long and start with &apos;S&apos;.
              </Typography>
              <Typography variant="body2">
                The format includes a built-in typo check: SHA256(minikey + &apos;?&apos;) must have a first byte of 0x00. Only about 1
                in 256 random strings passes, so most typos are caught.
              </Typography>
            </Alert>
          </Stack>
        </CardContent>
      </Card>
    </Stack>
  )
}
