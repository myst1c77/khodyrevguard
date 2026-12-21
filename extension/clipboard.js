chrome.runtime.onMessage.addListener((request, sender, respond) => {
  if (sender.id !== chrome.runtime.id || request.type !== 'copy') return
  const field = document.querySelector('textarea')
  field.value = request.value
  field.select()
  try { respond(document.execCommand('copy')) } finally { field.value = '' }
})
