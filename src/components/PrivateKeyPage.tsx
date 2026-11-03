import { Box, Stack, Typography } from '@mui/material'
import { ArrowRight, Shuffle } from '@phosphor-icons/react'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { Separator } from '@/components/ui/separator'
import { CodeValue, FieldCaption } from '@/components/CodeValue'
import { QRCodeDisplay } from '@/components/QRCodeDisplay'
import { usePageState } from '@/hooks/usePageState'
import { generateRandomPrivateKey, type WifSteps } from '@/lib/keys'
import {
  editDecodeInput,
  editHex,
  editValidationInput,
  INITIAL_PRIVATE_KEY_STATE,
  privateKeyView,
  syncPrivateKey,
} from '@/state/privateKey'

const monoInput = { '& input': { fontFamily: 'var(--font-mono)', fontSize: '0.875rem' } }

function WifProcess({ title, steps, testId }: { title: string; steps: WifSteps; testId: string }) {
  const flag = steps.compressionFlag ? ' & Compression Flag (01)' : ''
  return (
    <Stack spacing={2} sx={{ flex: 1, minWidth: 0 }}>
      <Typography variant="h6">{title} WIF Process</Typography>
      <Stack direction={{ xs: 'column', lg: 'row' }} spacing={2}>
        <CodeValue label={`Step 1: Add Version Byte (80)${flag}`} value={steps.extendedKey} />
        <CodeValue label="Step 2: Double SHA-256 Hash" value={steps.secondSha256} caption={`First SHA-256: ${steps.firstSha256}`} />
      </Stack>
      <Stack direction={{ xs: 'column', lg: 'row' }} spacing={2}>
        <CodeValue label="Step 3: Checksum (First 4 Bytes of Step 2)" value={steps.checksum} />
        <CodeValue label="Step 4: Append Checksum to Step 1" value={steps.extendedKeyWithChecksum} />
      </Stack>
      <Stack direction="row" spacing={2} sx={{ alignItems: 'flex-start' }}>
        <CodeValue label={`Final: Base58 Encoded WIF (${title})`} value={steps.wif} copyable highlight testId={testId} />
        <QRCodeDisplay value={steps.wif} title={`${title} WIF`} size={100} />
      </Stack>
    </Stack>
  )
}

export function PrivateKeyPage() {
  const [state, update] = usePageState('v2:private-key-page', INITIAL_PRIVATE_KEY_STATE, syncPrivateKey)
  const view = privateKeyView(state)

  return (
    <Stack spacing={4}>
      <Box sx={{ textAlign: 'center' }}>
        <Typography variant="h4" component="h2" sx={{ fontWeight: 700, mb: 1 }}>
          Private Key
        </Typography>
        <Typography color="text.secondary">
          Demonstrates Bitcoin private key encoding, decoding, and validation using WIF format.
        </Typography>
      </Box>

      {/* WIF Encoding Section */}
      <Card>
        <CardHeader>
          <CardTitle sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
            <ArrowRight />
            WIF Encoding
          </CardTitle>
          <CardDescription>Convert a private key from hexadecimal format to Wallet Import Format (WIF)</CardDescription>
        </CardHeader>
        <CardContent>
          <Stack spacing={3}>
            <Box sx={{ maxWidth: { md: '50%' } }}>
              <Stack spacing={1}>
                <Label htmlFor="private-key-hex">Private Key (Hex)</Label>
                <Stack direction="row" spacing={1} sx={{ alignItems: 'flex-start' }}>
                  <Input
                    id="private-key-hex"
                    value={state.hex}
                    onChange={(e) => update(editHex(state, e.target.value))}
                    placeholder="64 character hexadecimal private key"
                    error={!!view.hexError}
                    helperText={view.hexError}
                    sx={monoInput}
                  />
                  <Button
                    variant="outline"
                    size="icon"
                    onClick={() => update(editHex(state, generateRandomPrivateKey()))}
                    title="Generate Random"
                    aria-label="Generate random private key"
                  >
                    <Shuffle size={16} />
                  </Button>
                </Stack>
              </Stack>
            </Box>

            {view.encoding && (
              <Stack spacing={3}>
                <Separator />
                <Stack direction={{ xs: 'column', xl: 'row' }} spacing={4}>
                  <WifProcess title="Compressed" steps={view.encoding.compressed} testId="wif-compressed" />
                  <WifProcess title="Uncompressed" steps={view.encoding.uncompressed} testId="wif-uncompressed" />
                </Stack>
              </Stack>
            )}
          </Stack>
        </CardContent>
      </Card>

      {/* WIF Decoding Section */}
      <Card>
        <CardHeader>
          <CardTitle sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
            <ArrowRight />
            WIF Decoding
          </CardTitle>
          <CardDescription>Decode a WIF private key to see its components</CardDescription>
        </CardHeader>
        <CardContent>
          <Stack spacing={2}>
            <Stack spacing={1}>
              <Label htmlFor="wif-input">WIF Private Key</Label>
              <Input
                id="wif-input"
                value={state.decodeInput.value}
                onChange={(e) => update(editDecodeInput(state, e.target.value))}
                placeholder="Enter WIF format private key"
                error={view.decoding && !view.decoding.valid}
                helperText={view.decoding?.error}
                sx={monoInput}
              />
            </Stack>

            {view.decoding?.privateKeyHex !== undefined && (
              <Stack spacing={2}>
                <Separator />
                <Stack direction={{ xs: 'column', md: 'row' }} spacing={2} useFlexGap sx={{ flexWrap: 'wrap' }}>
                  <Box sx={{ flex: '1 1 40%' }}>
                    <CodeValue label="Version Byte" value={`0x${view.decoding.version}`} />
                  </Box>
                  <Box sx={{ flex: '1 1 40%' }}>
                    <CodeValue label="Private Key (Hex)" value={view.decoding.privateKeyHex} copyable testId="decoded-private-key" />
                  </Box>
                  <Stack spacing={0.5} sx={{ flex: '1 1 40%' }}>
                    <FieldCaption>Compression Flag</FieldCaption>
                    <Box>
                      <Badge variant={view.decoding.compressed ? 'default' : 'secondary'}>
                        {view.decoding.compressed ? `Compressed (0x${view.decoding.compressionFlag})` : 'Uncompressed (none)'}
                      </Badge>
                    </Box>
                  </Stack>
                  <Stack spacing={0.5} sx={{ flex: '1 1 40%' }}>
                    <FieldCaption>Checksum</FieldCaption>
                    <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
                      <Box component="code" sx={{ p: 1, bgcolor: 'grey.100', borderRadius: 1, fontFamily: 'var(--font-mono)', fontSize: '0.75rem' }}>
                        {view.decoding.checksum}
                      </Box>
                      <Badge variant={view.decoding.checksumValid ? 'success' : 'destructive'}>
                        {view.decoding.checksumValid ? 'Checksum valid' : 'Checksum invalid'}
                      </Badge>
                    </Stack>
                  </Stack>
                </Stack>
              </Stack>
            )}
          </Stack>
        </CardContent>
      </Card>

      {/* WIF Validation Section */}
      <Card>
        <CardHeader>
          <CardTitle sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
            <ArrowRight />
            WIF Validation
          </CardTitle>
          <CardDescription>Validate any string as a potential WIF private key</CardDescription>
        </CardHeader>
        <CardContent>
          <Stack spacing={2}>
            <Stack spacing={1}>
              <Label htmlFor="validation-input">String to Validate</Label>
              <Input
                id="validation-input"
                value={state.validationInput.value}
                onChange={(e) => update(editValidationInput(state, e.target.value))}
                placeholder="Enter any string to validate as WIF"
                sx={monoInput}
              />
            </Stack>

            {view.validation && (
              <Stack spacing={1}>
                <FieldCaption>Validation Result</FieldCaption>
                <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
                  <Badge variant={view.validation.valid ? 'success' : 'destructive'}>{view.validation.valid ? 'Valid' : 'Invalid'}</Badge>
                  {view.validation.error && (
                    <Typography variant="body2" color="error.main" component="span">
                      {view.validation.error}
                    </Typography>
                  )}
                </Stack>
              </Stack>
            )}
          </Stack>
        </CardContent>
      </Card>
    </Stack>
  )
}
