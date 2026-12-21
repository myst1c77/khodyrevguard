// Serialized by chrome.scripting.executeScript. Keep this function self-contained.
export function insertPassword(value, url) {
  if (location.href !== url || !document.hasFocus()) return false
  let field = document.activeElement
  while (field?.shadowRoot?.activeElement) field = field.shadowRoot.activeElement
  const input = field instanceof HTMLInputElement && ['password', 'text'].includes(field.type)
  if (!input && !(field instanceof HTMLTextAreaElement)) return false
  if (field.matches(':disabled, [readonly]') || !field.getClientRects().length ||
      (field.maxLength >= 0 && field.maxLength < value.length)) return false
  const prototype = input ? HTMLInputElement.prototype : HTMLTextAreaElement.prototype
  Object.getOwnPropertyDescriptor(prototype, 'value').set.call(field, value)
  field.dispatchEvent(new Event('input', { bubbles: true, composed: true }))
  field.dispatchEvent(new Event('change', { bubbles: true }))
  return field.value === value
}
