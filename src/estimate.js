import { ZxcvbnFactory } from '@zxcvbn-ts/core'
import { adjacencyGraphs, dictionary } from '@zxcvbn-ts/language-common'
import { dictionary as english } from '@zxcvbn-ts/language-en'
import { dictionary as russian } from '@zxcvbn-ts/language-ru'
import { words } from './words.js'

const estimator = new ZxcvbnFactory({
  maxLength: 512,
  graphs: adjacencyGraphs,
  dictionary: {
    ...dictionary, ...english, ...russian,
    local: ['пароль', 'сложныйпароль', 'самыйсложныйпароль', 'длинныйпароль',
      'суперпароль', 'надёжныйпароль', 'надежныйпароль', 'простойпароль', 'секретныйпароль',
      'оченьсложныйпароль', 'correct horse battery staple', 'correcthorsebatterystaple',
      'thisismypassword', 'mypassword', 'привет', 'любовь', 'секрет', 'парол', 'мойпароль', 'приветмир',
      'явлюблен', 'ятебялюблю', 'ялюблютебя', 'йцукен', 'фыва', 'йцукенгшщзхъ',
      'руддщ', 'ghbdtn', 'gfhjkm', 'qwerty', 'admin', 'password', 'khodyrevguard',
      'россия', 'москва', 'солнышко', 'зайчик', 'супер', 'абракадабра', 'марина', 'настя',
      'андрей', 'миша', 'саша', 'дима', '1234567890', 'абвгдеёжзийклмнопрстуфхцчшщъыьэюя'],
    phraseRu: words.ru, phraseEn: words.en,
  },
})

// The frequency/name tables in language-ru are transliterated. Keep the
// original too: it captures Cyrillic keyboard walks, repeats and local words.
const letters = Object.fromEntries([...'абвгдеёжзийклмнопрстуфхцчшщъыьэюя'].map((c, i) =>
  [c, 'a b v g d e yo zh z i y k l m n o p r s t u f kh ts ch sh sch - y - e yu ya'.split(' ')[i]]))

function candidates(text) {
  const values = new Set([text, text.normalize('NFKC').replace(/[\u200B-\u200F\uFEFF]/gu, '')])
  if (/[а-яё]/iu.test(text)) {
    values.add(text.toLowerCase().replace(/[а-яё]/gu, c => letters[c].replace('-', '')))
  }
  // Match non-BMP characters as single symbols instead of UTF-16 halves.
  const symbols = new Map()
  if (/[\u{10000}-\u{10ffff}]/u.test(text)) values.add([...text].map(c => {
    if (c.length === 1) return c
    if (!symbols.has(c)) symbols.set(c, String.fromCharCode(0xe000 + symbols.size))
    return symbols.get(c)
  }).join(''))
  return values
}

// A short generator phrase must not earn the same credit as an arbitrary
// string of its character length. Use the actual word pool as an upper bound.
const pools = [new Set(words.en), new Set(words.ru)]
function phraseLimit(text) {
  const parts = text.toLowerCase().split(/[ _.-]/)
  if (parts.length < 3 || parts.length > 12) return Infinity
  const digits = text.match(/[0-9]/g)?.length || 0
  if (digits > 1) return Infinity
  const pool = pools.find(set => parts.every(part => set.has(part.replace(/\d$/, ''))))
  if (!pool) return Infinity
  return parts.length * Math.log10(pool.size) + (digits ? Math.log10(10 * parts.length) : 0)
}

export function estimate(text) {
  const length = [...text].length
  if (length < 1 || length > 128) throw new RangeError('Введите от 1 до 128 символов.')
  let best
  for (const candidate of candidates(text)) {
    if (candidate.length > 512) continue
    const result = estimator.check(candidate)
    if (!best || result.guesses < best.guesses) best = result
  }
  // Only release aggregate values from the worker. Never return tokens or matched words.
  const patterns = new Set()
  const labels = {
    dictionary: 'Слово или имя', spatial: 'Клавиатура', repeat: 'Повтор',
    sequence: 'Последовательность', date: 'Дата', regex: 'Год',
  }
  for (const m of best.sequence) {
    if (m.pattern === 'dictionary' && m.dictionaryName === 'passwords-common')
      patterns.add('Частый пароль')
    else if (labels[m.pattern]) patterns.add(labels[m.pattern])
    if (m.l33t) patterns.add('Замена букв')
  }
  if (/(?:19|20)[0-9]{2}/.test(text)) patterns.add('Год')
  if (/^\s+$/u.test(text)) patterns.add('Только пробелы')
  // A dictionary stem decorated only with a short number or punctuation
  // is a poor choice even when the estimator counts many variations.
  const stem = best.sequence.some(m => m.pattern === 'dictionary' && m.token.length >= 4
    && best.sequence.every(part => part === m || !/\p{L}/u.test(part.token))
    && best.sequence.reduce((n, part) => n + (part === m ? 0 : part.token.length), 0) <= 8)
  const log = Math.min(phraseLimit(text), Math.log10(Math.max(1, best.guesses)))
  let level = [3, 6, 10, 14].filter(bound => log >= bound).length
  if (length < 8 || /^\s+$/u.test(text)) level = Math.min(level, 1)
  if (length < 12) level = Math.min(level, 2)
  if (length < 15) level = Math.min(level, 3)
  if (stem) {
    level = Math.min(level, 1)
    patterns.add('Простая основа')
  }
  if (best.sequence.length === 1 && ['spatial', 'sequence', 'date'].includes(best.sequence[0].pattern))
    level = Math.min(level, 1)
  if (patterns.has('Частый пароль') && best.sequence.every(m => m.pattern !== 'bruteforce' || m.token.length < 3)
    && best.sequence.length <= 4) level = Math.min(level, 2)
  const variety = new Set(text).size
  if (variety === 1) level = 0
  if (variety <= 2 && length < 24) level = Math.min(level, 1)
  if (variety <= 2) patterns.add('Мало разных знаков')
  return { length, level, patterns: [...patterns], log: Math.min(20, log), breach: null }
}
