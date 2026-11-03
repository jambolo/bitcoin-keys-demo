import { lazy, Suspense, useState } from 'react'
import { Box, CircularProgress, Container, Tab, Tabs, Typography } from '@mui/material'
import { Coins, Key, MapPin, Plant, Shield } from '@phosphor-icons/react'
import { BitcoinErrorBoundary } from '@/components/BitcoinErrorBoundary'

// Each page loads on first use
const PrivateKeyPage = lazy(() => import('@/components/PrivateKeyPage').then((m) => ({ default: m.PrivateKeyPage })))
const PublicKeyPage = lazy(() => import('@/components/PublicKeyPage').then((m) => ({ default: m.PublicKeyPage })))
const AddressPage = lazy(() => import('@/components/AddressPage').then((m) => ({ default: m.AddressPage })))
const MiniKeyPage = lazy(() => import('@/components/MiniKeyPage').then((m) => ({ default: m.MiniKeyPage })))
const SeedPage = lazy(() => import('@/components/SeedPage').then((m) => ({ default: m.SeedPage })))

const TABS = [
  { value: 'private-key', label: 'Private Key', icon: <Key size={16} />, page: <PrivateKeyPage /> },
  { value: 'public-key', label: 'Public Key', icon: <Shield size={16} />, page: <PublicKeyPage /> },
  { value: 'address', label: 'Address', icon: <MapPin size={16} />, page: <AddressPage /> },
  { value: 'mini-key', label: 'Mini Key', icon: <Coins size={16} />, page: <MiniKeyPage /> },
  { value: 'seed', label: 'Seed Phrase', icon: <Plant size={16} />, page: <SeedPage /> },
]

function App() {
  const [activeTab, setActiveTab] = useState(TABS[0].value)
  const active = TABS.find((tab) => tab.value === activeTab) ?? TABS[0]

  return (
    <Box sx={{ minHeight: '100vh', background: 'linear-gradient(180deg, #f6f8fb 0%, #ffffff 35%, #f7fafc 100%)' }}>
      <Container maxWidth="xl" sx={{ py: 4, px: { xs: 2, md: 3 } }}>
        <Box sx={{ textAlign: 'center', mb: 4 }}>
          <Typography variant="h3" component="h1" sx={{ mb: 1.5 }}>
            Bitcoin Address and Keys Demo
          </Typography>
          <Typography variant="subtitle1" color="text.secondary" sx={{ maxWidth: 760, mx: 'auto' }}>
            Explore Bitcoin cryptography through interactive demonstrations of key generation, encoding, and address derivation
            processes.
          </Typography>
        </Box>

        <Box sx={{ border: 1, borderColor: 'divider', borderRadius: 2, bgcolor: 'background.paper', mb: 3 }}>
          <Tabs
            value={active.value}
            onChange={(_, value: string) => setActiveTab(value)}
            variant="scrollable"
            scrollButtons="auto"
            allowScrollButtonsMobile
            sx={{ px: 1.5 }}
          >
            {TABS.map((tab) => (
              <Tab key={tab.value} icon={tab.icon} iconPosition="start" value={tab.value} label={tab.label} />
            ))}
          </Tabs>
        </Box>

        <BitcoinErrorBoundary key={active.value} fallbackTitle={`${active.label} Error`}>
          <Suspense
            fallback={
              <Box sx={{ display: 'flex', justifyContent: 'center', py: 8 }}>
                <CircularProgress aria-label="Loading page" />
              </Box>
            }
          >
            {active.page}
          </Suspense>
        </BitcoinErrorBoundary>

        <Box component="footer" sx={{ textAlign: 'center', mt: 6 }}>
          <Typography variant="caption" color="text.secondary">
            Version {__APP_VERSION__}
          </Typography>
        </Box>
      </Container>
    </Box>
  )
}

export default App
