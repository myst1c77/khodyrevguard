import { createIcons, ShieldCheck, Dices, Columns2, ChevronDown, ListChecks, WandSparkles,
  Hash, Puzzle, CircleHelp, Moon, Sun, Droplet, Orbit, LockKeyhole, ScanLine, Ruler, BookOpen,
  Fingerprint, Download, ArrowUpRight, RefreshCw, Upload, Copy, Eraser, X, Eye, EyeOff, KeyRound } from 'lucide'
import { generate } from '../extension/generator.js'
import { hash } from './hash.js'
import { start, analyze } from './client.js'
import { advice, title, checkBreach, withBreach, leakStatus, duration, parseList, report, number } from './results.js'

const $ = id => document.getElementById(id)
const all = selector => [...document.querySelectorAll(selector)]
const icon = name => '<i data-lucide="' + name + '"></i>'
const icons = { ShieldCheck, Dices, Columns2, ChevronDown, ListChecks, WandSparkles, Hash, Puzzle,
  CircleHelp, Moon, Sun, Droplet, Orbit, LockKeyhole, ScanLine, Ruler, BookOpen, Fingerprint,
  Download, ArrowUpRight, RefreshCw, Upload, Copy, Eraser, X, Eye, EyeOff, KeyRound }
const paint = (root = document) => createIcons({ icons, root, attrs: { 'aria-hidden': 'true' } })
const checked = key => $(key).checked
const value = key => $(key).value
let timer
function toast(message) {
  clearTimeout(timer)
  $('toast').textContent = message
  $('toast').hidden = false
  timer = setTimeout(() => { $('toast').hidden = true }, 2700)
}
async function copy(text) {
  try { await navigator.clipboard.writeText(text); toast('Скопировано в буфер обмена') }
  catch { toast('Нет доступа к буферу. Скопируйте вручную.') }
}

const pages = {
  check: ['Проверка пароля', 'Узнайте, насколько легко угадать пароль и как его усилить.'],
  generator: ['Генератор паролей', 'Создайте случайный пароль или фразу из нескольких слов.'],
  compare: ['Сравнение паролей', 'Проверьте два варианта по одной шкале.'],
  replace: ['Замена пароля', 'Сравните старый пароль с пятью новыми вариантами.'],
  audit: ['Аудит списка', 'Найдите слабые и повторяющиеся пароли без выгрузки списка на сервер.'],
  hash: ['Хеширование', 'Рассчитайте контрольную сумму текста на устройстве.'],
  extension: ['Расширение для браузера', 'Создавайте пароли прямо в полях на сайтах.'],
}
function navigate() {
  const name = location.hash.slice(1)
  const page = Object.hasOwn(pages, name) ? name : 'check'
  for (const id of Object.keys(pages)) $(id).hidden = page !== id
  for (const a of all('nav a')) {
    a.classList.toggle('active', a.hash === '#' + page)
    if (a.classList.contains('active')) a.setAttribute('aria-current','page')
    else a.removeAttribute('aria-current')
  }
  $('more').classList.toggle('active', !!$('links').querySelector('.active'))
  document.querySelector('h1').textContent = pages[page][0]
  $('subtitle').textContent = pages[page][1]
  document.title = pages[page][0] + ' · KhodyrevGuard'
  if (!['hash','extension'].includes(page)) start()
  if (page === 'generator' && !$('generated').childElementCount) create()
  window.scrollTo(0,0)
}
window.addEventListener('hashchange', navigate)
function dropdown(button, menu, open) {
  $(menu).hidden = !open
  $(button).setAttribute('aria-expanded', open)
}
document.addEventListener('click', e => {
  for (const [button, menu] of [['theme','themes'], ['more','links']])
    dropdown(button, menu, $(button).contains(e.target) && $(menu).hidden)
})
document.addEventListener('keydown', e => {
  if (e.key !== 'Escape') return
  dropdown('more','links',false)
  dropdown('theme','themes',false)
})
function changeTheme(theme) {
  const themes = all('#themes button')
  if (!themes.some(b => b.dataset.theme === theme)) theme = 'light'
  document.documentElement.dataset.theme = theme
  for (const button of themes) {
    button.classList.toggle('active', button.dataset.theme === theme)
    button.onclick = () => changeTheme(button.dataset.theme)
  }
  $('theme').innerHTML = icon(theme === 'light' ? 'moon' : 'sun')
  paint($('theme'))
  try { localStorage.setItem('theme', theme) } catch {}
}
let saved
try { saved = localStorage.getItem('theme') } catch {}
changeTheme(saved)

function modal(heading, markup) {
  $('modalTitle').textContent = heading
  $('body').innerHTML = markup
  $('modal').showModal()
}
$('close').onclick = () => $('modal').close()
$('modal').onclose = () => { $('body').replaceChildren() }
for (const b of all('[data-help]')) b.onclick = () => modal('Как работает проверка', `
  <p>Оценка идёт в браузере. Модель <a href="https://zxcvbn-ts.github.io/zxcvbn/" target="_blank" rel="noopener">zxcvbn-ts</a> ищет знакомые слова, имена, даты, повторы, замены букв и движения по клавиатуре. Проверяем также транслитерацию русских слов.</p>
  <p>Границы уровней 1–4 соответствуют примерно тысяче, миллиону, 10 миллиардам и 100 триллионам предполагаемых попыток. Для высшего уровня нужно от 15 символов. Короткие строки и простые шаблоны получают более низкую оценку.</p>
  <p>Это ориентир. Уникальность для каждого сайта, менеджер паролей и второй фактор важны даже при высокой оценке.</p>
  <p>Только по отдельной команде сервис <a href="https://haveibeenpwned.com/Passwords" target="_blank" rel="noopener">Have I Been Pwned</a> получит первые пять символов хеша SHA-1 и ваш IP. Остаток хеша сверяется на устройстве. Отсутствие совпадений не гарантирует безопасность.</p>
  <p>Сайт сохраняет только тему. Введённые значения остаются во вкладке до очистки или перезагрузки. Буфер обмена и сохранённые отчёты очищайте отдельно.</p>`)
function download(rows) {
  modal('Скачать отчёт', '<p>Без паролей, их фрагментов и хешей. В отчёте будут длина, оценка и рекомендации.</p><div class="buttons">' +
    ['JSON','CSV','HTML','TXT'].map(f => '<button>' + f + '</button>').join('') + '</div>')
  for (const button of all('#body button')) button.onclick = () => {
    const format = button.textContent.toLowerCase()
    const url = URL.createObjectURL(new Blob([report(rows, format)], { type: 'application/octet-stream' }))
    const link = document.createElement('a')
    link.download = 'KhodyrevGuard.' + format
    link.href = url
    link.click()
    setTimeout(() => URL.revokeObjectURL(url), 30000)
    $('modal').close()
  }
}

const states = {}
for (const box of all('[data-field]')) {
  const id = box.dataset.field
  const state = states[id] = { serial: 0 }
  box.innerHTML = `<div class="field">${icon('key-round')}<input type="password" id="${id}" spellcheck="false" autocomplete="off" autocorrect="off" autocapitalize="off" placeholder="Введите пароль">
    <button class="icon" hidden title="Очистить" aria-label="Очистить">${icon('x')}</button>
    <button class="icon" hidden title="Копировать" aria-label="Копировать">${icon('copy')}</button>
    <button class="icon" title="Показать пароль" aria-label="Показать пароль">${icon('eye')}</button></div>`
  const field = $(id)
  const [clear, clip, show] = box.querySelectorAll('button')
  state.mask = (visible = false) => {
    field.type = visible ? 'text' : 'password'
    show.innerHTML = icon(visible ? 'eye-off' : 'eye')
    show.title = visible ? 'Скрыть пароль' : 'Показать пароль'
    show.setAttribute('aria-label', show.title)
    paint(show)
  }
  show.onclick = () => state.mask(field.type === 'password')
  clear.onclick = () => { field.value = ''; field.oninput(); field.focus() }
  clip.onclick = () => copy(field.value)
  field.oninput = () => {
    const serial = ++state.serial
    state.abort?.abort()
    state.abort = null
    clearTimeout(state.timer)
    state.result = null
    if (!field.value) state.mask()
    clear.hidden = clip.hidden = !field.value
    if (id === 'old') $('variants').replaceChildren()
    const tooLong = field.value.length > 256 || [...field.value].length > 128
    render(id, tooLong ? 'Максимум 128 символов' : field.value ? 'Проверяем…' : '')
    if (!field.value || tooLong) return
    state.timer = setTimeout(async () => {
      const result = await analyze(field.value, id)
      if (serial !== state.serial || result.cancelled) return
      if (!result.error) state.result = result
      render(id, result.error)
    }, 55)
  }
}

function askBreach(id) {
  const state = states[id]
  if (!state.result) return
  const serial = state.serial
  modal('Проверить утечки?', '<p>Have I Been Pwned увидит ваш IP и первые 5 символов хеша SHA-1. Сам пароль и полный хеш останутся в браузере.</p><div class="buttons"><button class="primary" id="confirm">Проверить в HIBP</button><button id="cancel">Отмена</button></div>')
  $('cancel').onclick = () => $('modal').close()
  $('confirm').onclick = async () => {
    $('modal').close()
    if (serial !== state.serial) return
    state.abort = new AbortController()
    render(id)
    let count
    try { count = await checkBreach(value(id), state.abort.signal) }
    catch { count = 'error' }
    if (serial !== state.serial) return
    state.abort = null
    state.result = withBreach(state.result, count)
    render(id)
  }
}
$('leak').onclick = () => askBreach('password')
$('save').onclick = () => download([states.password.result])
$('quick').onclick = () => openCheck(generate({length:16}), true)
function openCheck(password, reveal = false) {
  $('password').value = password
  states.password.mask(reveal)
  $('password').oninput()
  if (location.hash && location.hash !== '#check') location.hash = 'check'
  window.scrollTo(0,0)
}
function render(id, message = '') {
  const s = states[id]
  const r = s.result
  if (id === 'password') return drawMeter(r, message)
  const panel = $(id).closest('[data-field]').nextElementSibling
  panel.textContent = message
  if (r) {
    panel.innerHTML = '<b>' + title(r) + ' · ' + r.level + '/4</b><p>' + r.length + ' симв. · ' +
      (r.patterns.join(', ') || 'Нет явных шаблонов') + '</p><p>' + advice(r) + '</p><button class="link">Проверить утечки</button>'
    const button = panel.querySelector('button')
    button.disabled = !!s.abort || r.breach > 0
    button.onclick = () => askBreach(id)
    if (s.abort || r.breach !== null)
      button.textContent = s.abort ? 'Проверяем…' : leakStatus(r) + (r.breach === 'error' ? ' · Повторить' : '')
  }
  const a = states.first.result, b = states.second.result
  $('winner').textContent = !a || !b ? 'Введите оба пароля для сравнения.' :
    value('first') === value('second') ? 'Пароли совпадают.' :
    a.level === b.level ? 'Уровень одинаковый. Сравните длину и найденные шаблоны.' :
    'Выше оценка у пароля ' + (a.level > b.level ? 'A' : 'Б') + '. ' +
    (a.level < 3 && b.level < 3 ? 'Лучше создать новый вариант.' : 'Проверьте его на утечки перед использованием.')
}

function dial() {
  const point = (angle, radius) => [132 - Math.cos(angle) * radius, 132 - Math.sin(angle) * radius]
  const step = Math.PI / 5
  let svg = ''
  for (let i=0; i<5; i++) {
    const a = point(i * step + .116, 117), b = point((i+1) * step - .116,117)
    svg += `<path d="M${a} A117 117 0 0 1 ${b}" stroke-width="20" stroke-linecap="round" fill="none"/>`
  }
  for (let i=0; i<=30; i++) {
    const theta = i * Math.PI / 30
    const [x,y] = point(theta, 94), [x2,y2] = point(theta, i%6 ? 89 : 84)
    svg += `<line x1="${x}" y1="${y}" x2="${x2}" y2="${y2}" stroke-width="2" stroke-linecap="round"/>`
  }
  $('dial').innerHTML = svg
}
const forms = new Intl.PluralRules('ru')
const word = n => ({ one: 'символ', few: 'символа', many: 'символов' })[forms.select(n)]
function fact(id, text, good) {
  $(id).textContent = text || '—'
  $(id).className = text ? good ? 'good' : 'warn' : ''
}
function drawMeter(r, message = '') {
  const n = value('password').length > 256 ? 129 : [...value('password')].length
  document.querySelector('.analyzer').classList.toggle('filled', n > 0)
  $('counter').textContent = n > 128 ? 'Более 128 символов' : number(n) + ' ' + word(n)
  $('leak').disabled = !r || !!states.password.abort || r.breach > 0
  $('breach').hidden = !r || (!states.password.abort && r.breach === null)
  $('breach').textContent = !r ? '' : states.password.abort ? 'Проверяем в HIBP…' :
    r.breach === 0 ? 'В HIBP совпадений нет. Другие утечки возможны.' : 'HIBP · ' + leakStatus(r)
  $('summary').hidden = !r
  const words = r?.patterns.filter(p => ['Слово или имя','Частый пароль'].includes(p))
  const other = r?.patterns.filter(p => !words.includes(p))
  fact('length', r && (n >= 15 ? 'От 15 символов' : 'Лучше от 15'), n >= 15)
  fact('dict', r && (words.length ? 'Есть совпадения' : 'Не замечены'), !words?.length)
  fact('pattern', r && (other.length ? other[0] : 'Не замечены'), !other?.length)
  const color = r ? ['#d94764','#e35642','#d28b11','#168d79','#0a9970'][r.level] : 'var(--brand)'
  document.querySelector('.meter').style.setProperty('--grade', color)
  all('#dial path').forEach((el,i) => el.classList.toggle('lit', !!r && i <= r.level))
  if (r) $('grade').innerHTML = r.level + '<small>/ 4</small>'
  else if (!$('grade').querySelector('svg')) {
    $('grade').innerHTML = icon('lock-keyhole')
    paint($('grade'))
  }
  $('verdict').textContent = message || (r ? title(r) : 'Нет оценки')
  $('tip').textContent = r ? advice(r) : n > 128 ? 'Обрезать пароль для оценки небезопасно.' :
    message ? 'Анализ на устройстве' : 'Введите пароль, чтобы увидеть оценку и рекомендации.'
  if (!r) {
    for (const id of ['signals','explain','models']) $(id).replaceChildren()
    return
  }
  $('signals').innerHTML = r.patterns.map(label => '<span>' + label + '</span>').join('')
  const order = Math.round(r.log)
  const approx = order <= 14 ? number(10 ** order) : '10' + [...String(order)].map(c => '⁰¹²³⁴⁵⁶⁷⁸⁹'[c]).join('')
  $('explain').textContent = r.breach > 0 ? 'Пароль уже встречался в утечках. Его стоит заменить независимо от сложности.' :
    'Оценка числа попыток — ' + (r.log >= 20 ? 'от 10²⁰' : 'порядка ' + approx) + '.'
  if (!(r.breach > 0)) {
    if (r.patterns.includes('Простая основа')) $('explain').textContent += ' Слово с короткими добавками снижает итоговую оценку.'
    else if (r.length < 15) $('explain').textContent += ' Для высшего уровня нужно хотя бы 15 символов.'
  }
  $('models').hidden = r.breach > 0
  $('models').innerHTML = [['Вход · 100 попыток/час',100 / 3600],['Медленный хеш · 10 тыс./с',1e4],['Быстрый хеш · 10 млрд/с',1e10]]
    .map(([label,rate]) => '<div><b>' + duration(10 ** r.log / rate, r.log >= 20) + '</b><small>' + label + '</small></div>').join('')
}

async function variants(container, items) {
  container.replaceChildren()
  for (const password of items) {
    const row = document.createElement('div')
    row.className = 'item'
    row.innerHTML = `<div><b></b><small>Проверяем…</small></div>
      <button title="Скопировать" aria-label="Скопировать" class="icon">${icon('copy')}</button>
      <button title="Разобрать пароль" aria-label="Разобрать пароль" class="icon">${icon('shield-check')}</button>`
    row.querySelector('b').textContent = password
    const [clip, check] = row.querySelectorAll('button')
    clip.onclick = () => copy(password)
    check.onclick = () => openCheck(password)
    container.append(row)
    paint(row)
  }
  for (const [i,row] of [...container.children].entries()) {
    if (!row.isConnected) break
    const r = await analyze(items[i])
    row.querySelector('small').textContent = r.error || (title(r) + ' · ' + r.level + '/4 · ' + r.length + ' симв.')
  }
}

let generation = 0
async function create() {
  const request = ++generation
  const box = $('generated')
  try {
    const phrase = $('randomOptions').hidden ? (await import('./generate.js')).phrase : null
    if (request !== generation) return
    const values = Array.from({length: +value('amount')}, () => phrase ?
      phrase({language:value('lang'), count:+value('count'), separator:value('sep'), caps:checked('caps'), digit:checked('digit')}) :
      generate({length:+value('size'), ...Object.fromEntries(['lower','upper','digits','symbols','extra','exclude'].map(k => [k,checked(k)]))}))
    variants(box, values)
  } catch (e) { box.textContent = e.message }
}
for (const mode of ['phrase','random']) $(mode).onclick = () => {
  for (const id of ['phrase','random']) {
    $(id).setAttribute('aria-pressed', id === mode)
    $(id+'Options').hidden = id !== mode
  }
  create()
}
for (const key of ['size','count']) $(key).oninput = () => {
  document.querySelector('output[for=' + key + ']').value = value(key)
}
$('generator').onchange = create
$('create').onclick = create
$('renew').onclick = () => variants($('variants'), Array.from({length:5}, () => generate({length:18})))

let job, results, fileVersion = 0
function stopAudit() {
  fileVersion++
  job?.abort()
  job = null
  results = []
  $('export').hidden = true
  $('progress').textContent = ''
  $('table').replaceChildren()
  $('run').textContent = 'Начать аудит'
}
$('list').oninput = $('spaces').onchange = $('online').onchange = stopAudit
$('clear').onclick = () => { stopAudit(); $('list').value = '' }
$('load').onclick = () => $('file').click()
async function loadFile(file) {
  const version = ++fileVersion
  if (!file) return
  if (!/\.txt$/i.test(file.name) || file.size > 128*1024) return toast('Нужен файл TXT до 128 КБ.')
  try {
    const data = await file.text()
    if (fileVersion !== version) return
    stopAudit()
    $('list').value = data
  } catch { toast('Не удалось прочитать файл.') }
}
$('file').onchange = () => { loadFile($('file').files[0]); $('file').value = '' }
$('list').ondragover = e => e.preventDefault()
$('list').ondrop = e => { e.preventDefault(); loadFile(e.dataTransfer.files[0]) }
$('export').onclick = () => download(results)
$('run').onclick = async () => {
  if (job) return stopAudit()
  stopAudit()
  let rows
  if (value('list').length > 131072) return toast('Список слишком большой.')
  try { rows = parseList(value('list'), checked('spaces')) }
  catch (e) { $('progress').textContent = e.message; return }
  job = new AbortController()
  const {signal} = job
  const cache = new Map()
  const seen = new Set()
  for (const row of rows) {
    if (cache.has(row.value)) seen.add(row.value)
    cache.set(row.value, null)
  }
  $('run').textContent = 'Остановить'
  for (const {value:password,index} of rows) {
    let result = cache.get(password)
    if (!result) {
      result = await analyze(password)
      if (signal.aborted) return
      if (result.error) { stopAudit(); $('progress').textContent = result.error; return }
      if (checked('online')) {
        let count
        try { count = await checkBreach(password, signal) } catch { count = 'error' }
        if (signal.aborted) return
        result = withBreach(result, count)
      }
      cache.set(password,result)
    }
    results.push({...result,index,duplicate:seen.has(password)})
    $('progress').textContent = 'Обработано ' + results.length + ' из ' + rows.length
  }
  job = null
  $('progress').textContent = 'Всего ' + results.length + ' · Слабых ' + results.filter(r => r.level < 2).length +
    ' · Записей с повторами ' + results.filter(r => r.duplicate).length +
    ' · ' + (checked('online') ? 'В утечках ' + results.filter(r => r.breach > 0).length + ' · Ошибок HIBP ' + results.filter(r => r.breach === 'error').length : 'Утечки не проверялись')
  $('table').innerHTML = '<table><thead><tr><th>№</th><th>Длина</th><th>Оценка</th><th>Дубликат</th><th>Утечки</th></tr></thead><tbody>' +
    results.map(r => `<tr><td>${r.index}</td><td>${r.length}</td><td>${title(r)} · ${r.level}/4</td><td>${r.duplicate ? 'Да' : 'Нет'}</td><td>${leakStatus(r)}</td></tr>`).join('') + '</tbody></table>'
  $('run').textContent = 'Повторить'
  $('export').hidden = false
}

let serial = 0
async function renderHash() {
  const id = ++serial
  $('copyHash').disabled = true
  $('digest').textContent = '…'
  try {
    const digest = await hash(value('input'),value('algo'),value('format'))
    if (id !== serial) return
    $('digest').textContent = digest
    $('copyHash').disabled = false
  } catch { if (id === serial) $('digest').textContent = 'Нужен защищённый контекст HTTPS или localhost.' }
}
$('input').oninput = $('algo').onchange = $('format').onchange = renderHash
$('clearHash').onclick = () => { $('input').value = ''; renderHash() }
$('copyHash').onclick = () => copy($('digest').textContent)
function reset() {
  stopAudit()
  for (const id of Object.keys(states)) { $(id).value = ''; $(id).oninput() }
  $('list').value = $('input').value = ''
  generation++
  $('generated').replaceChildren()
  $('modal').close()
  renderHash()
}
$('reset').onclick = () => { reset(); toast('Данные вкладки очищены') }
window.addEventListener('pagehide',reset)
dial()
paint()
reset()
navigate()
