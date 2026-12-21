import { generate, defaults } from './generator.js'
import { insertPassword } from './fill.js'

const menu = 'generate'
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => chrome.contextMenus.create({
    id: menu, title: 'Сгенерировать пароль', contexts: ['editable'],
    documentUrlPatterns: ['https://*/*', 'http://*/*'],
  }))
})

async function copy(value) {
  if (navigator.clipboard?.writeText) {
    try { await navigator.clipboard.writeText(value); return } catch { /* Older builds */ }
  }
  if (!(await chrome.runtime.getContexts({ contextTypes: ['OFFSCREEN_DOCUMENT'] })).length) {
    await chrome.offscreen.createDocument({
      url: 'clipboard.html', reasons: ['CLIPBOARD'],
      justification: 'Записать сгенерированный пароль в буфер по команде пользователя',
    })
  }
  try {
    if (!await chrome.runtime.sendMessage({ type: 'copy', value })) throw new Error('clipboard')
  } finally {
    await chrome.offscreen.closeDocument().catch(() => {})
  }
}

async function indicate(tabId, text, message) {
  await chrome.action.setBadgeBackgroundColor({ tabId, color: text === 'OK' ? '#127561' : '#a43b1d' })
  await chrome.action.setTitle({ tabId, title: 'KhodyrevGuard · ' + message })
  await chrome.action.setBadgeText({ tabId, text })
  setTimeout(() => {
    chrome.action.setBadgeText({ tabId, text: '' }).catch(() => {})
    chrome.action.setTitle({ tabId, title: 'KhodyrevGuard' }).catch(() => {})
  }, 6000)
}

async function handle(info, tabId) {
  try {
    const value = generate(await chrome.storage.local.get(defaults))
    await copy(value)
    const result = await chrome.scripting.executeScript({
      target: { tabId, frameIds: [info.frameId ?? 0] },
      func: insertPassword, args: [value, info.frameUrl || info.pageUrl],
    }).catch(() => [])
    if (result[0]?.result) return indicate(tabId, 'OK', 'Пароль вставлен и скопирован')
    return indicate(tabId, '!', 'Пароль только скопирован. Вставьте вручную')
  } catch {
    return indicate(tabId, '×', 'Не удалось создать или скопировать пароль. Откройте расширение')
  }
}

let queue = Promise.resolve()
chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (info.menuItemId !== menu || !info.editable || tab?.id == null) return
  queue = queue.then(() => handle(info, tab.id)).catch(() => {})
})
