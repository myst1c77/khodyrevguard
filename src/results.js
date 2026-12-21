import { hash } from './hash.js'

export const levels = ['Очень слабый', 'Слабый', 'Средний', 'Надёжный', 'Очень надёжный']
export const title = result => result.breach > 0 ? 'Найден в утечках' : levels[result.level]
export const number = n => n.toLocaleString('ru-RU')

export function advice(r) {
  if (r.breach > 0) return 'Замените пароль везде, где вы его использовали. Для каждого сайта создайте новый.'
  if (r.patterns.includes('Повтор')) return 'Повторяющийся фрагмент легко предсказать. Замените его случайными словами или символами.'
  if (r.patterns.includes('Клавиатура')) return 'Откажитесь от дорожек по клавишам. Выберите случайную комбинацию.'
  if (r.level <= 2 && r.patterns.length) return 'Есть знакомый шаблон. Вместо слова с датой или цифрами возьмите несколько случайных слов.'
  if (r.length < 15) return 'Для входа без второго фактора лучше выбрать 15 символов или больше.'
  if (r.level < 3) return 'Сделайте пароль длиннее и избегайте личных данных. Поможет генератор.'
  return 'Используйте этот пароль только для одного сайта и включите второй фактор.'
}

export function parseRange(body, suffix) {
  const rows = body.trim().split(/\r?\n/)
  if (!rows.every(line => /^[A-F0-9]{35}:\d+$/i.test(line))) throw new Error('Invalid HIBP response')
  const match = rows.find(row => row.slice(0, 35).toUpperCase() === suffix)
  return match ? Number(match.slice(36)) : 0
}

export async function checkBreach(password, signal) {
  const digest = await hash(password, 'SHA-1', 'upper')
  const response = await fetch('https://api.pwnedpasswords.com/range/' + digest.slice(0, 5), {
    signal: AbortSignal.any([signal, AbortSignal.timeout(9000)]),
    headers: { 'Add-Padding': 'true' }, credentials: 'omit', cache: 'no-store',
    redirect: 'error', referrerPolicy: 'no-referrer',
  })
  if (!response.ok) throw new Error('HIBP unavailable')
  return parseRange(await response.text(), digest.slice(5))
}

export function withBreach(r, count) {
  return { ...r, breach: count, level: count > 0 ? 0 : r.level }
}
export function leakStatus(r) {
  if (r.breach === null) return 'Нет проверки'
  if (r.breach === 'error') return 'Сервис недоступен'
  return r.breach ? number(r.breach) + ' совпадений' : 'Совпадений нет'
}

export function duration(seconds, lowerBound = false) {
  if (seconds < 1) return 'Менее секунды'
  if (seconds > 31557600 * 1e6) return 'Свыше 1 млн лет'
  for (const [size, label] of [[31557600, 'г.'], [86400, 'дн.'], [3600, 'ч'], [60, 'мин'], [1, 'с']]) {
    if (seconds >= size) return (lowerBound ? 'Более ' : '≈ ') + number(Math.round(seconds / size)) + ' ' + label
  }
}

export function parseList(text, splitSpaces = false) {
  const rows = text.split(splitSpaces ? /\s+/u : /\r\n?|\n/).map((value, i) => ({ value, index: i + 1 }))
    .filter(row => row.value.length)
  if (rows.length === 0 || rows.length > 200) throw new Error('Нужно от 1 до 200 паролей.')
  const invalid = rows.find(row => [...row.value].length > 128)
  if (invalid) throw new Error('Больше 128 символов в записи № ' + invalid.index + '.')
  return rows
}

// Explicit allowlist. No source strings, partial masks, hashes or matches.
export function report(results, format) {
  const data = results.map((r, i) => ({
    '№': r.index ?? i + 1, 'Длина': r.length, 'Уровень (0–4)': r.level, 'Оценка': title(r),
    'Шаблоны': r.patterns.join(', ') || 'Не замечены', 'Утечки': leakStatus(r),
    'Дубликат': r.duplicate ? 'Да' : 'Нет', 'Рекомендация': advice(r),
  }))
  if (format === 'json') return JSON.stringify(data, null, 2)
  const rows = [Object.keys(data[0]), ...data.map(Object.values)]
  if (format === 'html') {
    const escape = s => String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
    return '<!doctype html><html lang="ru"><meta charset="utf-8"><title>KhodyrevGuard</title>' +
      '<style>body{font:16px/1.5 system-ui;color:#242441;margin:4%}table{border-collapse:collapse}th,td{border:1px solid #dbdaed;text-align:left;padding:12px}th{background:#edeaff}</style>' +
      '<h1>KhodyrevGuard · Отчёт</h1><p>Оценка приблизительная. Номера соответствуют порядку ввода.</p><table>' +
      rows.map((row,i) => {const t = i ? 'td' : 'th'; return '<tr>' +
        row.map(v => '<'+t+'>'+escape(v)+'</'+t+'>').join('') + '</tr>'}).join('') + '</table></html>'
  }
  if (format === 'csv') return '\uFEFF' + rows.map(row => row.map(v => '"' + String(v).replaceAll('"','""') + '"').join(';')).join('\r\n')
  return rows.map(row => row.join('\t')).join('\n')
}
