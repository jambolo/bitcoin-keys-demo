import { Alert, Box, Stack, Typography } from '@mui/material'
import { ArrowRight, Shuffle } from '@phosphor-icons/react'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { Separator } from '@/components/ui/separator'
import { CodeValue, FieldCaption } from '@/components/CodeValue'
import { usePageState } from '@/hooks/usePageState'
import { encodeWif, generateRandomPrivateKey } from '@/lib/keys'
import { editValidationInput, editWif, INITIAL_PUBLIC_KEY_STATE, publicKeyView, syncPublicKey } from '@/state/publicKey'

const monoInput = { '& input': { fontFamily: 'var(--font-mono)', fontSize: '0.875rem' } }

export function PublicKeyPage() {
  const [state, update] = usePageState('v2:public-key-page', INITIAL_PUBLIC_KEY_STATE, syncPublicKey)
  const view = publicKeyView(state)
  const derived = view.derived

  return (
    <Stack spacing={4}>
      <Box sx={{ textAlign: 'center' }}>
        <Typography variant="h4" component="h2" sx={{ fontWeight: 700, mb: 1 }}>
          Public Key
        </Typography>
        <Typography color="text.secondary">Derive public keys from private keys and validate public key formats.</Typography>
      </Box>

      {/* Derivation Section */}
      <Card>
        <CardHeader>
          <CardTitle sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
            <ArrowRight />
            Public Key Derivation
          </CardTitle>
          <CardDescription>Derive a public key from a private key in WIF format</CardDescription>
        </CardHeader>
        <CardContent>
          <Stack spacing={3}>
            <Stack spacing={1}>
              <Label htmlFor="wif-derivation">Private Key (WIF)</Label>
              <Stack direction="row" spacing={1} sx={{ alignItems: 'flex-start' }}>
                <Input
                  id="wif-derivation"
                  value={state.wif}
                  onChange={(e) => update(editWif(state, e.target.value))}
                  placeholder="Enter WIF format private key"
                  error={!!view.wifError}
                  helperText={view.wifError ?? 'Shared with the Private Key and Address pages'}
                  sx={monoInput}
                />
                <Button
                  variant="outline"
                  size="icon"
                  onClick={() => update(editWif(state, encodeWif(generateRandomPrivateKey(), true)))}
                  title="Generate Random"
                  aria-label="Generate random private key"
                >
                  <Shuffle size={16} />
                </Button>
              </Stack>
            </Stack>

            {derived && (
              <Stack spacing={2}>
                <Separator />
                <Stack direction={{ xs: 'column', lg: 'row' }} spacing={3}>
                  <Stack spacing={2} sx={{ flex: 1, minWidth: 0 }}>
                    <CodeValue label="Private Key (Hex)" value={derived.privateKeyHex} copyable />
                    <Stack spacing={0.5}>
                      <FieldCaption>Compression Flag</FieldCaption>
                      <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
                        <Badge variant={derived.compressed ? 'default' : 'secondary'}>{derived.compressed ? 'Compressed' : 'Uncompressed'}</Badge>
                        <Typography variant="body2" color="text.secondary">
                          Public key is {derived.description.byteLength} bytes ({derived.description.hexLength} hex chars)
                        </Typography>
                      </Stack>
                    </Stack>
                  </Stack>

                  <Box sx={{ flex: 1, minWidth: 0 }}>
                    <CodeValue
                      label="Derived Public Key"
                      value={derived.publicKey}
                      copyable
                      highlight
                      testId="derived-public-key"
                      caption={`Prefix ${derived.description.prefix}: ${derived.description.prefixMeaning}`}
                    />
                  </Box>
                </Stack>

                <Alert severity="info">
                  <Typography variant="subtitle2" sx={{ mb: 0.5 }}>
                    Derivation Process
                  </Typography>
                  <Typography variant="body2">1. Private key k → elliptic curve point multiplication K = k·G on secp256k1</Typography>
                  <Typography variant="body2">
                    2.{' '}
                    {derived.compressed
                      ? `Compressed format: prefix ${derived.description.prefix} (${derived.description.yParity} y) + x-coordinate`
                      : 'Uncompressed format: prefix 04 + x-coordinate + y-coordinate'}
                  </Typography>
                  <Typography variant="body2">3. Result: {derived.description.byteLength}-byte public key</Typography>
                </Alert>
              </Stack>
            )}
          </Stack>
        </CardContent>
      </Card>

      {/* Validation Section */}
      <Card>
        <CardHeader>
          <CardTitle sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
            <ArrowRight />
            Public Key Validation
          </CardTitle>
          <CardDescription>Validate a public key in hexadecimal format</CardDescription>
        </CardHeader>
        <CardContent>
          <Stack spacing={2}>
            <Stack spacing={1}>
              <Label htmlFor="pubkey-validation">Public Key (Hex)</Label>
              <Input
                id="pubkey-validation"
                value={state.validationInput.value}
                onChange={(e) => update(editValidationInput(state, e.target.value))}
                placeholder="Enter public key in hexadecimal format"
                helperText={derived && state.validationInput.value === derived.publicKey ? 'Populated from the derived public key above' : undefined}
                sx={monoInput}
              />
            </Stack>

            {view.validation && (
              <Stack spacing={2}>
                <Separator />
                <Stack direction={{ xs: 'column', md: 'row' }} spacing={2}>
                  <Stack spacing={0.5} sx={{ flex: 1 }}>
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

                  {view.validatedKey && (
                    <Stack spacing={0.5} sx={{ flex: 1, minWidth: 0 }}>
                      <FieldCaption>Format Details</FieldCaption>
                      <Typography variant="body2">
                        <strong>Length:</strong> {view.validatedKey.hexLength} characters ({view.validatedKey.byteLength} bytes)
                      </Typography>
                      <Typography variant="body2">
                        <strong>Type:</strong> {view.validatedKey.compressed ? 'Compressed' : 'Uncompressed'}
                      </Typography>
                      <Typography variant="body2">
                        <strong>Prefix:</strong> {view.validatedKey.prefix} ({view.validatedKey.prefixMeaning})
                      </Typography>
                      <Typography variant="body2" sx={{ wordBreak: 'break-all' }}>
                        <strong>x:</strong> <code>{view.validatedKey.x}</code>
                      </Typography>
                      <Typography variant="body2" sx={{ wordBreak: 'break-all' }}>
                        <strong>y:</strong> <code>{view.validatedKey.y}</code>
                      </Typography>
                    </Stack>
                  )}
                </Stack>

                <Alert severity="info">
                  <Typography variant="subtitle2" sx={{ mb: 0.5 }}>
                    Validation Checks
                  </Typography>
                  <Typography variant="body2">• Hexadecimal characters only (0-9, A-F)</Typography>
                  <Typography variant="body2">• Valid prefix: 02/03 (compressed) or 04 (uncompressed)</Typography>
                  <Typography variant="body2">• Correct length: 66 chars (compressed) or 130 chars (uncompressed)</Typography>
                  <Typography variant="body2">• Point lies on the secp256k1 elliptic curve</Typography>
                </Alert>
              </Stack>
            )}
          </Stack>
        </CardContent>
      </Card>
    </Stack>
  )
}
