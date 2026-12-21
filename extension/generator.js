export const groups = {
  lower: 'abcdefghijklmnopqrstuvwxyz',
  upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  digits: '0123456789',
  symbols: '!@#$%^&*()-_=+[]{};:,.?/',
  extra: "\\|`~<>'\"",
}
export const similar = '0Oo1Il|i5S2Z8B6G9gq'
export const defaults = Object.freeze({
  length: 12, lower: true, upper: true, digits: true, symbols: true, extra: false, exclude: true,
})

export function alphabet(options) {
  return Object.entries(groups)
    .filter(([name]) => options[name] === true)
    .map(([, letters]) => [...letters].filter(c => !options.exclude || !similar.includes(c)).join(''))
}

export function randomBelow(limit) {
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 2 ** 32) throw new RangeError()
  const cutoff = 2 ** 32 - (2 ** 32 % limit)
  const buffer = new Uint32Array(1)
  do { crypto.getRandomValues(buffer) } while (buffer[0] >= cutoff)
  return buffer[0] % limit
}

export function generate(settings = {}) {
  const options = { ...defaults, ...settings }
  const sets = alphabet(options)
  if (!sets.length) throw new RangeError('Выберите хотя бы одну группу символов.')
  if (!Number.isInteger(options.length) || options.length < 8 || options.length > 64)
    throw new RangeError('Длина должна быть от 8 до 64 символов.')
  const pool = sets.join('')
  // Conditioning a uniform draw on all groups being present keeps valid strings equiprobable.
  for (;;) {
    const result = Array.from({ length: options.length }, () => pool[randomBelow(pool.length)]).join('')
    if (sets.every(set => [...result].some(c => set.includes(c)))) return result
  }
}
