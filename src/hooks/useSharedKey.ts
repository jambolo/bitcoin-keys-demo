import { useEffect } from 'react'
import { encodeWif, generateRandomPrivateKey } from '@/lib/keys'
import { usePersistentKV } from './usePersistentKV'

// The private key shared by the Private Key, Public Key, and Address pages, as a WIF ('' when none)
export const SHARED_KEY_STORAGE_KEY = 'v2:current-key'

export function useSharedKey(): [string, (wif: string) => void] {
  const [wif, setWif] = usePersistentKV(SHARED_KEY_STORAGE_KEY, '')

  // A random key on the very first visit only; a cleared key stays cleared
  useEffect(() => {
    if (window.localStorage.getItem(SHARED_KEY_STORAGE_KEY) === null) {
      setWif(encodeWif(generateRandomPrivateKey(), true))
    }
  }, [setWif])

  return [wif, setWif]
}
