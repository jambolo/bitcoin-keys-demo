// @vitest-environment node
import { describe, expect, it } from 'vitest'
import { derivedFrom, EMPTY_FIELD, overrideDerived, resolveDerived } from './derived'

describe('derived fields', () => {
  it('derives from the parent', () => {
    expect(derivedFrom('a')).toEqual({ value: 'a', source: 'a' })
    expect(resolveDerived(EMPTY_FIELD, 'a')).toEqual({ value: 'a', source: 'a' })
  })

  it('keeps a user override while the parent is unchanged', () => {
    const edited = overrideDerived(derivedFrom('a'), 'typed')
    expect(edited).toEqual({ value: 'typed', source: 'a' })
    expect(resolveDerived(edited, 'a')).toBe(edited)
  })

  it('replaces a user override when the parent changes', () => {
    const edited = overrideDerived(derivedFrom('a'), 'typed')
    expect(resolveDerived(edited, 'b')).toEqual({ value: 'b', source: 'b' })
  })
})
