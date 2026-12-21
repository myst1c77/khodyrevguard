import { words } from './words.js'
import { randomBelow } from '../extension/generator.js'

export function phrase({ language, count, separator, caps, digit }) {
  const pool = words[language]
  const numeric = digit ? randomBelow(count) : -1
  const parts = Array.from({length: count}, (_, i) => {
    const word = pool[randomBelow(pool.length)]
    return (caps ? word[0].toUpperCase() + word.slice(1) : word) + (i === numeric ? randomBelow(10) : '')
  })
  const text = parts.join(separator)
  // Very long words can exceed the analyzer's 128-character limit.
  if (text.length <= 128) return text
  return phrase({language, count, separator, caps, digit})
}
