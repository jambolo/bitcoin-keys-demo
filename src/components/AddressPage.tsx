import { Box, Stack, Typography } from '@mui/material'
import { Shuffle } from '@phosphor-icons/react'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { Separator } from '@/components/ui/separator'
import { CodeValue, FieldCaption } from '@/components/CodeValue'
import { CopyButton } from '@/components/CopyButton'
import { QRCodeDisplay } from '@/components/QRCodeDisplay'
import { usePageState } from '@/hooks/usePageState'
import { encodeWif, generateRandomPrivateKey } from '@/lib/keys'
import {
  addressView,
  editDecodeInput,
  editHash,
  editHex,
  editPublicKey,
  editValidationInput,
  editWif,
  INITIAL_ADDRESS_STATE,
  syncAddress,
} from '@/state/address'

const monoInput = { '& input': { fontFamily: 'var(--font-mono)', fontSize: '0.75rem' } }

export function AddressPage() {
  const [state, update] = usePageState('v2:address-page', INITIAL_ADDRESS_STATE, syncAddress)
  const view = addressView(state)
  const decoding = view.decoding

  const keyInputs = [
    { id: 'wif-input', label: 'Private Key (WIF)', value: state.wif, error: view.wifError, placeholder: 'Enter WIF private key...', edit: editWif },
    { id: 'hex-input', label: 'Private Key (Hex)', value: state.hex, error: view.hexError, placeholder: 'Enter hex private key...', edit: editHex },
    { id: 'pubkey-input', label: 'Public Key (Hex)', value: state.publicKey, error: view.publicKeyError, placeholder: 'Enter public key...', edit: editPublicKey },
    { id: 'hash-input', label: 'Public Key Hash (Hex)', value: state.hash, error: view.hashError, placeholder: 'Enter public key hash...', edit: editHash },
  ]

  return (
    <Stack spacing={3}>
      {/* Address Derivation */}
      <Card>
        <CardHeader>
          <CardTitle sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
            Address Derivation
            <Button
              variant="outline"
              size="sm"
              onClick={() => update(editWif(state, encodeWif(generateRandomPrivateKey(), true)))}
              sx={{ ml: 'auto' }}
              startIcon={<Shuffle size={16} />}
            >
              Random
            </Button>
          </CardTitle>
          <CardDescription>
            Generate Bitcoin addresses from private keys, public keys, or public key hashes. Editing a field updates the fields
            derived from it and clears fields it can no longer be derived from.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <Stack spacing={3}>
            <Stack direction={{ xs: 'column', md: 'row' }} spacing={2}>
              {keyInputs.map((input) => (
                <Stack spacing={1} sx={{ flex: 1, minWidth: 0 }} key={input.id}>
                  <Label htmlFor={input.id}>{input.label}</Label>
                  <Input
                    id={input.id}
                    value={input.value}
                    onChange={(e) => update(input.edit(state, e.target.value))}
                    placeholder={input.placeholder}
                    error={!!input.error}
                    helperText={input.error}
                    sx={monoInput}
                  />
                </Stack>
              ))}
            </Stack>

            {view.addresses && (
              <Stack spacing={2}>
                <Separator />
                <Typography variant="subtitle2">Generated Addresses (from the {view.addressSource})</Typography>
                <Stack spacing={2}>
                  {view.addresses.map((entry) => (
                    <Stack spacing={0.5} key={entry.type}>
                      <FieldCaption>{entry.label}</FieldCaption>
                      {entry.address ? (
                        <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
                          <Box sx={{ flex: 1, minWidth: 0 }}>
                            <Input
                              value={entry.address}
                              slotProps={{ htmlInput: { readOnly: true, 'aria-label': entry.label } }}
                              helperText={entry.note}
                              sx={monoInput}
                            />
                          </Box>
                          <CopyButton value={entry.address} label={entry.label} />
                          <QRCodeDisplay value={entry.address} title={entry.name} size={64} />
                        </Stack>
                      ) : (
                        <Typography variant="body2" color="text.secondary">
                          N/A: {entry.unavailable}
                        </Typography>
                      )}
                    </Stack>
                  ))}
                </Stack>
              </Stack>
            )}
          </Stack>
        </CardContent>
      </Card>

      {/* Address Decoding */}
      <Card>
        <CardHeader>
          <CardTitle>Address Decoding</CardTitle>
          <CardDescription>Decode Bitcoin addresses to see their components</CardDescription>
        </CardHeader>
        <CardContent>
          <Stack spacing={2}>
            <Stack spacing={1}>
              <Label htmlFor="address-input">Bitcoin Address</Label>
              <Input
                id="address-input"
                value={state.decodeInput}
                onChange={(e) => update(editDecodeInput(state, e.target.value))}
                placeholder="Enter Bitcoin address to decode..."
                error={decoding && !decoding.valid}
                helperText={decoding?.error}
                sx={monoInput}
              />
            </Stack>

            {decoding && (decoding.valid || decoding.payload) && (
              <Stack spacing={2}>
                <Separator />
                <Typography variant="subtitle2">Decoded Components</Typography>
                <Stack direction={{ xs: 'column', md: 'row' }} spacing={2} useFlexGap sx={{ flexWrap: 'wrap' }}>
                  {decoding.typeLabel && (
                    <Box sx={{ flex: '1 1 40%' }}>
                      <CodeValue label="Address Type" value={decoding.typeLabel} />
                    </Box>
                  )}
                  {decoding.network && (
                    <Box sx={{ flex: '1 1 40%' }}>
                      <CodeValue label="Network" value={decoding.network} />
                    </Box>
                  )}
                  <Box sx={{ flex: '1 1 40%' }}>
                    <CodeValue label="Encoding" value={decoding.encodingLabel ?? ''} />
                  </Box>
                  {decoding.payload && (
                    <Box sx={{ flex: '1 1 40%' }}>
                      <CodeValue label={decoding.payloadLabel ?? 'Payload'} value={decoding.payload} copyable testId="decoded-payload" />
                    </Box>
                  )}
                  {decoding.checksum && (
                    <Box sx={{ flex: '1 1 40%' }}>
                      <CodeValue label="Checksum" value={decoding.checksum} />
                    </Box>
                  )}
                </Stack>
              </Stack>
            )}
          </Stack>
        </CardContent>
      </Card>

      {/* Address Validation */}
      <Card>
        <CardHeader>
          <CardTitle>Address Validation</CardTitle>
          <CardDescription>Validate Bitcoin addresses for correctness</CardDescription>
        </CardHeader>
        <CardContent>
          <Stack spacing={2}>
            <Stack spacing={1}>
              <Label htmlFor="address-validation-input">Address to Validate</Label>
              <Input
                id="address-validation-input"
                value={state.validationInput.value}
                onChange={(e) => update(editValidationInput(state, e.target.value))}
                placeholder="Enter address to validate..."
                sx={monoInput}
              />
            </Stack>

            {view.validation && (
              <Stack spacing={1}>
                <Separator />
                <Stack direction="row" spacing={1} sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
                  <Badge variant={view.validation.valid ? 'success' : 'destructive'}>{view.validation.valid ? 'Valid' : 'Invalid'}</Badge>
                  <Typography variant="body2" color={view.validation.valid ? 'text.secondary' : 'error.main'}>
                    {view.validation.valid ? `${view.validation.typeLabel}, ${view.validation.network}` : view.validation.error}
                  </Typography>
                </Stack>
              </Stack>
            )}
          </Stack>
        </CardContent>
      </Card>
    </Stack>
  )
}
