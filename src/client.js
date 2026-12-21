// A single worker owns the dictionaries. Interleave interactive requests
// with list entries and discard superseded inputs before they reach the worker.
let pending
const queue = new Map()
let worker, current = 0

export function start() {
  if (worker) return
  worker = new Worker('assets/worker.js')
  worker.onmessage = ({ data }) => {
    if (data.id !== current) return
    pending(data.result ?? { error: data.error })
    pending = null
    dispatch()
  }
  worker.onerror = () => {
    worker.terminate()
    worker = undefined
    const error = { error: 'Модуль проверки не загрузился. Перезагрузите страницу.' }
    pending?.(error)
    queue.forEach(job => job.resolve(error))
    pending = null
    queue.clear()
  }
}
function dispatch() {
  if (pending || !queue.size) return
  const [key, job] = queue.entries().next().value
  queue.delete(key)
  pending = job.resolve
  worker.postMessage({ id: ++current, text: job.text })
}

export function analyze(text, key = Symbol()) {
  if (!text || [...text].length > 128) return Promise.resolve({ error: 'Введите от 1 до 128 символов.' })
  start()
  return new Promise(resolve => {
    queue.get(key)?.resolve({ cancelled: true })
    queue.set(key, { text, resolve })
    dispatch()
  })
}
