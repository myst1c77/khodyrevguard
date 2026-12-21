import { estimate } from './estimate.js'
self.onmessage = ({ data: { id, text } }) => {
  try { self.postMessage({ id, result: estimate(text) }) }
  catch { self.postMessage({ id, error: 'Не удалось рассчитать оценку. Проверьте длину пароля.' }) }
}
