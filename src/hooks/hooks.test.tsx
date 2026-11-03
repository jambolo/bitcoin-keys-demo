import { describe, expect, it } from 'vitest'
import { act, renderHook } from '@testing-library/react'
import { usePersistentKV } from './usePersistentKV'
import { SHARED_KEY_STORAGE_KEY, useSharedKey } from './useSharedKey'
import { LEGACY_STORAGE_KEYS, removeLegacyStorage } from './storage'
import { usePageState } from './usePageState'
import { decodeWif, encodeWif } from '@/lib/keys'
import { editHex, INITIAL_PRIVATE_KEY_STATE, syncPrivateKey } from '@/state/privateKey'

const KEY_ONE = '0000000000000000000000000000000000000000000000000000000000000001'
const WIF_ONE = encodeWif(KEY_ONE, true)

describe('usePersistentKV', () => {
  it('returns the initial value and persists updates as JSON', () => {
    const { result } = renderHook(() => usePersistentKV('k', { a: 1 }))
    expect(result.current[0]).toEqual({ a: 1 })
    act(() => result.current[1]({ a: 2 }))
    expect(result.current[0]).toEqual({ a: 2 })
    expect(JSON.parse(localStorage.getItem('k')!)).toEqual({ a: 2 })
  })

  it('reads an existing value', () => {
    localStorage.setItem('k', JSON.stringify('stored'))
    const { result } = renderHook(() => usePersistentKV('k', 'initial'))
    expect(result.current[0]).toBe('stored')
  })

  it('falls back to the initial value for corrupt JSON', () => {
    localStorage.setItem('k', '{not json')
    const { result } = renderHook(() => usePersistentKV('k', 'initial'))
    expect(result.current[0]).toBe('initial')
  })

  it('supports functional updates', () => {
    const { result } = renderHook(() => usePersistentKV('n', 1))
    act(() => {
      result.current[1]((n) => n + 1)
      result.current[1]((n) => n + 1)
    })
    expect(result.current[0]).toBe(3)
  })

  it('syncs instances in the same window', () => {
    const first = renderHook(() => usePersistentKV('shared', 'a'))
    const second = renderHook(() => usePersistentKV('shared', 'a'))
    act(() => first.result.current[1]('b'))
    expect(second.result.current[0]).toBe('b')
  })

  it('reloads on storage events from other windows', () => {
    const { result } = renderHook(() => usePersistentKV('k', 'a'))
    act(() => {
      localStorage.setItem('k', JSON.stringify('from another window'))
      window.dispatchEvent(new StorageEvent('storage', { key: 'k', storageArea: localStorage }))
    })
    expect(result.current[0]).toBe('from another window')
  })
})

describe('useSharedKey', () => {
  it('generates a valid compressed key on the first visit', () => {
    const { result } = renderHook(() => useSharedKey())
    const decoded = decodeWif(result.current[0])
    expect(decoded.valid).toBe(true)
    expect(decoded.compressed).toBe(true)
  })

  it('keeps an existing or cleared key', () => {
    localStorage.setItem(SHARED_KEY_STORAGE_KEY, JSON.stringify(''))
    const { result } = renderHook(() => useSharedKey())
    expect(result.current[0]).toBe('')
  })

  it('publishes changes', () => {
    const { result } = renderHook(() => useSharedKey())
    act(() => result.current[1](WIF_ONE))
    expect(JSON.parse(localStorage.getItem(SHARED_KEY_STORAGE_KEY)!)).toBe(WIF_ONE)
  })
})

describe('usePageState', () => {
  it('follows the shared key and publishes the page key from updates', () => {
    localStorage.setItem(SHARED_KEY_STORAGE_KEY, JSON.stringify(WIF_ONE))
    const page = renderHook(() => usePageState('page', INITIAL_PRIVATE_KEY_STATE, syncPrivateKey))
    const shared = renderHook(() => useSharedKey())
    expect(page.result.current[0].hex).toBe(KEY_ONE)

    const other = '0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d'
    act(() => page.result.current[1](editHex(page.result.current[0], other)))
    expect(shared.result.current[0]).toBe(encodeWif(other, true))

    act(() => shared.result.current[1](WIF_ONE))
    expect(page.result.current[0].hex).toBe(KEY_ONE)
  })
})

describe('removeLegacyStorage', () => {
  it('removes every legacy key and nothing else', () => {
    for (const key of LEGACY_STORAGE_KEYS) localStorage.setItem(key, '"x"')
    localStorage.setItem(SHARED_KEY_STORAGE_KEY, '"keep"')
    removeLegacyStorage()
    expect(LEGACY_STORAGE_KEYS.every((key) => localStorage.getItem(key) === null)).toBe(true)
    expect(localStorage.getItem(SHARED_KEY_STORAGE_KEY)).toBe('"keep"')
  })
})
