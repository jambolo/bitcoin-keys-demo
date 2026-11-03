import { useCallback, useEffect, useId, useRef, useState, type Dispatch, type SetStateAction } from 'react'

// Same-window change notification; the browser's `storage` event covers other windows
const CHANGE_EVENT = 'persistent-kv-change'

interface ChangeDetail {
  key: string
  origin: string
}

function readStored<T>(key: string, fallback: T): T {
  try {
    const raw = window.localStorage.getItem(key)
    return raw === null ? fallback : (JSON.parse(raw) as T)
  } catch {
    return fallback
  }
}

// useState persisted to localStorage as JSON and kept in sync across hook instances and windows
export function usePersistentKV<T>(key: string, initialValue: T): [T, Dispatch<SetStateAction<T>>] {
  const origin = useId()
  const initialRef = useRef(initialValue)
  const [value, setValue] = useState<T>(() => readStored(key, initialValue))
  const valueRef = useRef(value)

  useEffect(() => {
    const reload = () => {
      const stored = readStored(key, initialRef.current)
      valueRef.current = stored
      setValue(stored)
    }
    reload()

    const onChange = (event: Event) => {
      const detail = (event as CustomEvent<ChangeDetail>).detail
      if (detail.key === key && detail.origin !== origin) reload()
    }
    const onStorage = (event: StorageEvent) => {
      if (event.storageArea === window.localStorage && (event.key === key || event.key === null)) reload()
    }
    window.addEventListener(CHANGE_EVENT, onChange)
    window.addEventListener('storage', onStorage)
    return () => {
      window.removeEventListener(CHANGE_EVENT, onChange)
      window.removeEventListener('storage', onStorage)
    }
  }, [key, origin])

  const setPersistentValue = useCallback<Dispatch<SetStateAction<T>>>(
    (next) => {
      const resolved = next instanceof Function ? next(valueRef.current) : next
      if (Object.is(resolved, valueRef.current)) return
      valueRef.current = resolved
      setValue(resolved)
      try {
        window.localStorage.setItem(key, JSON.stringify(resolved))
      } catch {
        // Storage unavailable (private mode or quota); keep the in-memory value
      }
      window.dispatchEvent(new CustomEvent<ChangeDetail>(CHANGE_EVENT, { detail: { key, origin } }))
    },
    [key, origin],
  )

  return [value, setPersistentValue]
}
