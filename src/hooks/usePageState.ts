import { useCallback, useEffect } from 'react'
import { usePersistentKV } from './usePersistentKV'
import { useSharedKey } from './useSharedKey'

interface KeyedState {
  keySource: string
}

// Persisted page state that follows the shared key. `update` applies a transition result and
// publishes the page's key if it changed; the shared key is never written from an effect.
export function usePageState<S extends KeyedState>(
  storageKey: string,
  initialState: S,
  sync: (state: S, sharedWif: string) => S,
): [S, (next: S) => void] {
  const [sharedWif, setSharedWif] = useSharedKey()
  const [state, setState] = usePersistentKV<S>(storageKey, initialState)

  useEffect(() => {
    setState((current) => sync(current, sharedWif))
  }, [sharedWif, setState, sync])

  const update = useCallback(
    (next: S) => {
      setState(next)
      if (next.keySource !== sharedWif) setSharedWif(next.keySource)
    },
    [setState, setSharedWif, sharedWif],
  )

  return [state, update]
}
