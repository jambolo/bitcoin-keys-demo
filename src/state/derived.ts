// Editable fields whose value is derived from a parent value

// `source` is the parent value the field was last derived from. A user edit keeps `source`, so the
// edit survives until the parent changes; a parent change replaces the value.
export interface DerivedField {
  value: string
  source: string
}

export function derivedFrom(parent: string): DerivedField {
  return { value: parent, source: parent }
}

// Re-derives the field if its parent changed; otherwise keeps any user override
export function resolveDerived(field: DerivedField, parent: string): DerivedField {
  return field.source === parent ? field : derivedFrom(parent)
}

// A user edit: keeps the current parent as the source
export function overrideDerived(field: DerivedField, value: string): DerivedField {
  return { value, source: field.source }
}

export const EMPTY_FIELD: DerivedField = { value: '', source: '' }
