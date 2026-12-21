import { generate, defaults, alphabet } from './generator.js'

const status = document.querySelector('[role=status]')
const settings = await chrome.storage.local.get(defaults)
function render(message) {
  for (const [key, value] of Object.entries(settings)) {
    const input = document.getElementById(key)
    if (key === 'length') input.value = value
    else input.checked = value
  }
  document.querySelector('output').value = settings.length
  status.textContent = message || (settings.length < 15 ? 'Для входа без второго фактора лучше 15+' : 'Настройки сохраняются на устройстве')
}
function save() {
  render()
  chrome.storage.local.set(settings).catch(() => render('Не удалось сохранить настройки'))
}
document.querySelector('main').addEventListener('input', ({target}) => {
  const previous = settings[target.id]
  settings[target.id] = target.id === 'length' ? target.valueAsNumber : target.checked
  if (!alphabet(settings).length) {
    settings[target.id] = previous
    return render('Оставьте хотя бы одну группу символов')
  }
  save()
})
document.querySelector('#reset').onclick = () => { Object.assign(settings, defaults); save() }
document.querySelector('#copy').onclick = async () => {
  try {
    await navigator.clipboard.writeText(generate(settings))
    render('Новый пароль скопирован')
  } catch { render('Не удалось скопировать пароль') }
}
render()
