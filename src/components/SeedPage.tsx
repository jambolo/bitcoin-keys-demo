import { useEffect, useState } from 'react'
import { Alert, Box, FormControl, MenuItem, Paper, Select, Stack, Typography } from '@mui/material'
import { ArrowRight, Key, Shuffle } from '@phosphor-icons/react'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { Separator } from '@/components/ui/separator'
import { Textarea } from '@/components/ui/textarea'
import { CodeValue, FieldCaption } from '@/components/CodeValue'
import { QRCodeDisplay } from '@/components/QRCodeDisplay'
import { usePersistentKV } from '@/hooks/usePersistentKV'
import { generateMnemonic } from '@/lib/bip39'
import { STANDARD_ACCOUNT_PATHS } from '@/lib/hd'
import {
  DEFAULT_DERIVATION_PATH,
  pathSummary,
  seedAnalysis,
  seedDerivation,
  WORD_COUNT_OPTIONS,
  type SeedDerivation,
  type SeedInputs,
} from '@/state/seed'

// Runs the async seed derivation. Until the result for the current inputs arrives, the previous
// result stays on screen marked as pending, so the cards and their inputs do not unmount.
function useSeedDerivation({ phrase, passphrase, path }: SeedInputs): { derivation?: SeedDerivation; pending: boolean } {
  const [result, setResult] = useState<{ inputs: SeedInputs; derivation?: SeedDerivation }>()

  useEffect(() => {
    let cancelled = false
    const current = { phrase, passphrase, path }
    seedDerivation(current).then(
      (derivation) => !cancelled && setResult({ inputs: current, derivation }),
      () => !cancelled && setResult({ inputs: current }),
    )
    return () => {
      cancelled = true
    }
  }, [phrase, passphrase, path])

  const inputs = result?.inputs
  const fresh = inputs?.phrase === phrase && inputs?.passphrase === passphrase && inputs?.path === path
  return { derivation: result?.derivation, pending: !fresh }
}

export function SeedPage() {
  const [phrase, setPhrase] = usePersistentKV('v2:seed-phrase', '')
  const [passphrase, setPassphrase] = usePersistentKV('v2:seed-passphrase', '')
  const [path, setPath] = usePersistentKV('v2:seed-derivation-path', DEFAULT_DERIVATION_PATH)
  const [wordCount, setWordCount] = usePersistentKV('v2:seed-word-count', 12)

  const analysis = seedAnalysis(phrase)
  const pathCheck = pathSummary(path)
  const seed = useSeedDerivation({ phrase, passphrase, path })
  const derivation = analysis ? seed.derivation : undefined
  const pendingStyle = { opacity: seed.pending ? 0.5 : 1, transition: 'opacity 150ms' }

  return (
    <Stack spacing={4}>
      <Box sx={{ textAlign: 'center' }}>
        <Typography variant="h4" component="h2" sx={{ fontWeight: 700, mb: 1 }}>
          Seed Phrase
        </Typography>
        <Typography color="text.secondary">
          Generate and validate BIP-39 seed phrases and demonstrate hierarchical deterministic key derivation.
        </Typography>
      </Box>

      {/* Seed Generation and Validation */}
      <Card>
        <CardHeader>
          <CardTitle sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
            <ArrowRight />
            BIP-39 Seed Phrase
          </CardTitle>
          <CardDescription>Generate or enter a mnemonic seed phrase for hierarchical deterministic wallet creation</CardDescription>
        </CardHeader>
        <CardContent>
          <Stack spacing={3}>
            <Stack spacing={1}>
              <Label htmlFor="seed-phrase">Seed Phrase (Mnemonic)</Label>
              <Stack direction="row" spacing={1}>
                <Textarea
                  id="seed-phrase"
                  value={phrase}
                  onChange={(e) => setPhrase(e.target.value)}
                  placeholder="Enter or generate a BIP-39 mnemonic phrase (12, 15, 18, 21, or 24 words)"
                  sx={{ '& textarea': { fontFamily: 'var(--font-mono)', fontSize: '0.875rem' } }}
                  rows={3}
                />
                <Stack spacing={1}>
                  <FormControl size="small" sx={{ minWidth: 80 }}>
                    <Select
                      value={wordCount}
                      onChange={(e) => setWordCount(Number(e.target.value))}
                      inputProps={{ 'aria-label': 'Word count' }}
                    >
                      {WORD_COUNT_OPTIONS.map((count) => (
                        <MenuItem key={count} value={count}>
                          {count}
                        </MenuItem>
                      ))}
                    </Select>
                  </FormControl>
                  <Button
                    variant="outline"
                    size="icon"
                    onClick={() => setPhrase(generateMnemonic(wordCount))}
                    title="Generate Random"
                    aria-label="Generate random seed phrase"
                  >
                    <Shuffle size={16} />
                  </Button>
                </Stack>
              </Stack>
            </Stack>

            <Stack spacing={1}>
              <Label htmlFor="seed-passphrase">Phrase Extension (Optional)</Label>
              <Input
                id="seed-passphrase"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder="Optional phrase extension (sometimes called the BIP-39 passphrase or the 25th word)"
                helperText="Combined with the phrase as the PBKDF2 salt; a different phrase extension gives a completely different wallet"
              />
            </Stack>

            {analysis && (
              <Stack spacing={2}>
                <Separator />
                <Stack spacing={1}>
                  <FieldCaption>Validation Result</FieldCaption>
                  <Stack direction="row" spacing={1} sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
                    <Badge variant={analysis.valid ? 'success' : 'destructive'}>{analysis.valid ? 'Valid BIP-39' : 'Invalid BIP-39'}</Badge>
                    {analysis.error && (
                      <Typography variant="body2" color="error.main" component="span">
                        {analysis.error}
                      </Typography>
                    )}
                  </Stack>
                </Stack>

                {!analysis.valid && (
                  <Alert severity="info">
                    <strong>Wallet Compatibility:</strong> BIP-39 derives the seed from the phrase text itself, so keys are still derived
                    below. Most wallets refuse or warn about phrases that fail validation.
                  </Alert>
                )}
              </Stack>
            )}
          </Stack>
        </CardContent>
      </Card>

      {/* Seed Analysis */}
      {analysis && (
        <Card>
          <CardHeader>
            <CardTitle sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
              <ArrowRight />
              Phrase Analysis
            </CardTitle>
            <CardDescription>Detailed analysis of the entered seed phrase</CardDescription>
          </CardHeader>
          <CardContent>
            <Stack direction={{ xs: 'column', md: 'row' }} spacing={2}>
              <CodeValue label="Word Count" value={`${analysis.wordCount} words`} />
              <CodeValue label="Entropy" value={analysis.entropyBits !== undefined ? `${analysis.entropyBits} bits` : 'N/A'} />
              <CodeValue label="Checksum" value={analysis.checksumBits !== undefined ? `${analysis.checksumBits} bits` : 'N/A'} />
              <CodeValue label="Security Level" value={analysis.securityLevel ?? 'N/A'} />
            </Stack>
            {analysis.entropy && (
              <Box sx={{ mt: 2 }}>
                <CodeValue label="Entropy (Hex)" value={analysis.entropy} copyable />
              </Box>
            )}
          </CardContent>
        </Card>
      )}

      {/* Master Seed and Keys */}
      {derivation && (
        <Card sx={pendingStyle} aria-busy={seed.pending}>
          <CardHeader>
            <CardTitle sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
              <Key />
              Master Seed and Keys
            </CardTitle>
            <CardDescription>
              The 512-bit seed from PBKDF2-HMAC-SHA512 (2048 rounds), the BIP-32 root key, and account-level extended keys
            </CardDescription>
          </CardHeader>
          <CardContent>
            <Stack spacing={3}>
              <CodeValue label="Master Seed (Hex)" value={derivation.seedHex} copyable testId="master-seed" />
              <Stack direction="row" spacing={2} sx={{ alignItems: 'flex-start' }}>
                <CodeValue label="BIP-32 Root Key (m)" value={derivation.root.privateKey} copyable testId="root-key" />
                <QRCodeDisplay value={derivation.root.privateKey} title="Root xprv" size={100} />
              </Stack>

              <Separator />

              <Stack direction={{ xs: 'column', lg: 'row' }} spacing={4}>
                <Stack spacing={3} sx={{ flex: 1, minWidth: 0 }}>
                  <Typography variant="h6">Extended Private Keys</Typography>
                  {derivation.accounts.map((account) => (
                    <Stack direction="row" spacing={2} sx={{ alignItems: 'flex-start' }} key={account.path}>
                      <CodeValue label={`${account.prefix} (${account.label}, ${account.path})`} value={account.privateKey} copyable />
                      <QRCodeDisplay value={account.privateKey} title={account.prefix} size={100} />
                    </Stack>
                  ))}
                </Stack>

                <Stack spacing={3} sx={{ flex: 1, minWidth: 0 }}>
                  <Typography variant="h6">Extended Public Keys</Typography>
                  {derivation.accounts.map((account) => (
                    <Stack direction="row" spacing={2} sx={{ alignItems: 'flex-start' }} key={account.path}>
                      <CodeValue label={`${account.publicPrefix} (${account.label}, ${account.path})`} value={account.publicKey} copyable />
                      <QRCodeDisplay value={account.publicKey} title={account.publicPrefix} size={100} />
                    </Stack>
                  ))}
                </Stack>
              </Stack>
            </Stack>
          </CardContent>
        </Card>
      )}

      {/* HD Key Derivation */}
      {analysis && (
        <Card>
          <CardHeader>
            <CardTitle sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
              <ArrowRight />
              Hierarchical Deterministic Key Derivation
            </CardTitle>
            <CardDescription>
              Generate child keys using BIP-32 derivation paths. Enter a path up to the account level (m/purpose&apos;/coin_type&apos;/account&apos;).
            </CardDescription>
          </CardHeader>
          <CardContent>
            <Stack spacing={3}>
              <Stack spacing={1}>
                <Label htmlFor="derivation-path">Derivation Path (up to account level)</Label>
                <Input
                  id="derivation-path"
                  value={path}
                  onChange={(e) => setPath(e.target.value)}
                  placeholder={DEFAULT_DERIVATION_PATH}
                  error={!!pathCheck.error}
                  helperText={pathCheck.error ?? `Addresses: ${pathCheck.addressLabel}`}
                  sx={{ '& input': { fontFamily: 'var(--font-mono)' } }}
                />
              </Stack>

              <Paper variant="outlined" sx={{ p: 2 }}>
                <Typography variant="subtitle2" sx={{ mb: 1 }}>
                  Common Derivation Paths:
                </Typography>
                <Stack direction={{ xs: 'column', md: 'row' }} spacing={1} useFlexGap sx={{ flexWrap: 'wrap' }}>
                  {STANDARD_ACCOUNT_PATHS.map((standard) => (
                    <Typography variant="body2" sx={{ flex: '1 1 45%' }} key={standard.path}>
                      <Box component="code" sx={{ fontFamily: 'var(--font-mono)', bgcolor: 'grey.100', px: 0.5, borderRadius: 0.5 }}>
                        {standard.path}
                      </Box>{' '}
                      - {standard.description}
                    </Typography>
                  ))}
                </Stack>
              </Paper>

              {!pathCheck.error && derivation?.path.account && (
                <Stack direction={{ xs: 'column', lg: 'row' }} spacing={2} sx={pendingStyle}>
                  <CodeValue label={`Account Extended Private Key (${derivation.path.account.path})`} value={derivation.path.account.privateKey} copyable />
                  <CodeValue label={`Account Extended Public Key (${derivation.path.account.path})`} value={derivation.path.account.publicKey} copyable />
                </Stack>
              )}

              {!pathCheck.error && derivation?.path.children && (
                <Stack spacing={2} sx={pendingStyle} aria-busy={seed.pending}>
                  <Separator />
                  <Typography variant="subtitle2">
                    Derived Keys (first {derivation.path.children.length} addresses, receive chain 0)
                  </Typography>
                  <Stack spacing={2}>
                    {derivation.path.children.map((child) => (
                      <Paper variant="outlined" sx={{ p: 2 }} key={child.path}>
                        <Stack spacing={1.5}>
                          <FieldCaption>Path: {child.path}</FieldCaption>
                          <Stack direction={{ xs: 'column', lg: 'row' }} spacing={2}>
                            <CodeValue label="Private Key (WIF)" value={child.privateKeyWif} copyable />
                            <CodeValue label={`Address (${child.addressLabel})`} value={child.address} copyable testId="derived-address" />
                          </Stack>
                        </Stack>
                      </Paper>
                    ))}
                  </Stack>
                </Stack>
              )}
            </Stack>
          </CardContent>
        </Card>
      )}

      {/* About Section */}
      <Card>
        <CardHeader>
          <CardTitle>About BIP-39 and HD Wallets</CardTitle>
        </CardHeader>
        <CardContent>
          <Stack spacing={2}>
            <Box>
              <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 0.5 }}>
                BIP-39 (Mnemonic Seeds)
              </Typography>
              <Typography variant="body2" color="text.secondary">
                BIP-39 encodes random entropy plus a checksum as a sequence of words from a 2048-word list. The 512-bit seed is derived
                from the phrase text and an optional phrase extension (sometimes called the BIP-39 passphrase) with PBKDF2-HMAC-SHA512, and is the root of a hierarchical
                deterministic wallet.
              </Typography>
            </Box>
            <Box>
              <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 0.5 }}>
                BIP-32 (Hierarchical Deterministic Wallets)
              </Typography>
              <Typography variant="body2" color="text.secondary">
                BIP-32 enables the generation of multiple keys from a single seed. This allows users to generate many addresses from
                one backup, improving privacy and usability. Keys are derived using HMAC-SHA512, ensuring deterministic and reproducible
                wallet generation.
              </Typography>
            </Box>
            <Box>
              <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 0.5 }}>
                Derivation Paths
              </Typography>
              <Typography variant="body2" color="text.secondary">
                Different Bitcoin address types use different derivation paths. Legacy addresses use BIP-44 (m/44&apos;), nested SegWit
                addresses use BIP-49 (m/49&apos;), native SegWit uses BIP-84 (m/84&apos;), and Taproot uses BIP-86 (m/86&apos;). The
                extended keys for BIP-49 and BIP-84 accounts use the SLIP-132 prefixes yprv/ypub and zprv/zpub.
              </Typography>
            </Box>
          </Stack>
        </CardContent>
      </Card>
    </Stack>
  )
}
