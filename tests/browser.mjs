import { chromium } from 'playwright-core'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { generate } from '../extension/generator.js'

const url = process.env.KG_URL || 'http://127.0.0.1:43129/'
const browser = await chromium.launch({executablePath: process.env.CHROME_BIN})
const page = await browser.newPage({ viewport: {width:1366,height:840}, reducedMotion:'reduce' })
page.setDefaultTimeout(6000)
const errors = [], external = [], requests = []
page.on('pageerror', e => errors.push(e.message))
page.on('request', req => {
  requests.push(req.url())
  if (!req.url().startsWith(url)) external.push(req.url())
})
const test = 'TestSecret_ExAmPle-2026'
const digest = createHash('sha1').update(test).digest('hex').toUpperCase()
let response = 'match'
await page.route('https://api.pwnedpasswords.com/**', async route => {
  assert.equal(route.request().headers()['add-padding'],'true')
  if (response === 'delay') await new Promise(resolve => setTimeout(resolve,300))
  await route.fulfill({ status:response==='error' ? 503 : 200, contentType:'text/plain',
    body:digest.slice(5)+':32\r\n' })
})
const click = selector => page.click(selector)
const fill = (selector,s) => page.fill(selector,s)
const text = selector => page.locator(selector).textContent()
const go = async name => {
  await page.evaluate(name => location.hash=name,name)
  await page.waitForSelector('#'+name)
}
const leak = async () => { await click('#leak'); await click('#confirm') }
try {
  await page.goto(url)
  await page.waitForSelector('#password')
  await fill('#password',test)
  await page.waitForSelector('#check[aria-busy="false"] #save:enabled')
  assert.ok(!requests.some(r=>r.endsWith('generate.js')))
  assert.deepEqual(external,[])
  await click('#leak')
  await click('#cancel')
  assert.deepEqual(external,[])
  await leak()
  await page.waitForFunction(()=>document.querySelector('#verdict').textContent==='Найден в утечках')
  assert.deepEqual(external, ['https://api.pwnedpasswords.com/range/'+digest.slice(0,5)])
  assert.equal(await text('#grade'),'0/ 4')
  await fill('#password','Another-Demo-Only')
  await page.waitForSelector('#check[aria-busy="false"] #save:enabled')
  response = 'delay'
  await leak()
  await fill('#password','123')
  await page.waitForTimeout(380)
  assert.equal(await text('#breach'),'Нет проверки')
  response = 'error'
  await leak()
  await page.waitForFunction(()=>document.querySelector('#breach').textContent.includes('недоступен'))
  const inputTimes = await page.evaluate(async () => {
    const field = document.getElementById('password')
    const check = document.getElementById('check')
    const timings = []
    for (let i=0;i<20;i++) {
      const t=performance.now()
      field.value='Demo-Example-Test!'+i
      field.dispatchEvent(new Event('input'))
      await new Promise(resolve=>{
        const observer=new MutationObserver(()=>{
          if (check.getAttribute('aria-busy') === 'false') {observer.disconnect(); resolve()}
        })
        observer.observe(check,{attributeFilter:['aria-busy']})
      })
      timings.push(performance.now()-t)
    }
    return timings.sort((a,b)=>a-b)
  })
  console.log('Input to result (ms), median / p95',inputTimes[9].toFixed(1),inputTimes[18].toFixed(1))
  await click('#quick')
  assert.equal((await page.inputValue('#password')).length,16)
  await page.waitForSelector('#check[aria-busy="false"] #save:enabled')
  await fill('#password','🚀'.repeat(129))
  assert.equal(await text('#tip'),'Максимум 128 символов')
  await fill('#password','Анастасия2007')
  await page.waitForSelector('#check[aria-busy="false"] #save:enabled')
  const grade = await text('#verdict')
  await go('compare')
  await fill('#first','Анастасия2007')
  await fill('#second','kX4$awQ!7hN3jm2W')
  await page.waitForFunction(()=>document.querySelector('#winner').textContent.includes('пароля Б'))
  assert.ok((await page.locator('#pairs .result b').first().textContent()).includes(grade))
  await go('generator')
  await page.selectOption('#amount','8')
  await click('#phrase')
  await page.waitForFunction(()=>document.querySelectorAll('#generated b').length===8 && /[А-ЯЁ]/.test(document.querySelector('#generated b').textContent))
  await page.selectOption('#lang','en')
  await page.waitForFunction(()=>/^[A-Z]/.test(document.querySelector('#generated b').textContent))
  await page.locator('#generated [title="Разобрать пароль"]').first().click()
  await page.waitForSelector('#check[aria-busy="false"] #save:enabled')
  await go('replace')
  await click('#renew')
  assert.equal(await page.locator('#variants b').count(),5)
  await go('hash')
  await fill('#input','abc')
  await page.selectOption('#algo','MD5')
  assert.equal(await text('#digest'),'900150983cd24fb0d6963f7d28e17f72')
  await go('audit')
  const entries = Array.from({length:200},()=>generate({length:16}))
  const auditTimes = []
  for(let i=0;i<5;i++){
    await fill('#list',entries.join('\n'))
    const elapsed=await page.evaluate(async()=>{
      const t=performance.now()
      document.getElementById('run').click()
      return new Promise(resolve=>{
        const observer=new MutationObserver(()=>{
          if(document.querySelectorAll('tbody tr').length===200){
            observer.disconnect();resolve(performance.now()-t)
          }
        })
        observer.observe(document.getElementById('table'),{childList:true})
      })
    })
    auditTimes.push(Math.round(elapsed))
  }
  console.log('200 generated passwords, ms',auditTimes)
  await fill('#list',[test,'Анастасия2007','a b c',test].join('\n'))
  await click('#run')
  await page.waitForSelector('#export')
  assert.equal(await page.locator('tbody tr').count(),4)
  assert.ok((await page.locator('tbody tr').nth(1).textContent()).includes(grade))
  assert.equal(await page.locator('tbody tr').first().locator('td').nth(3).textContent(),'Да')
  await click('#export')
  const [file]=await Promise.all([page.waitForEvent('download'),page.locator('#body button').first().click()])
  const stream=await file.createReadStream()
  let content=''
  for await (const chunk of stream) content+=chunk.toString()
  assert.equal(JSON.parse(content).length,4)
  assert.ok(!content.includes(test))
  assert.equal(external.length,3)
  await click('#theme')
  await click('button[data-theme="dark"]')
  await click('#reset')
  assert.equal(await page.inputValue('#list'),'')
  assert.equal(await page.inputValue('#old'),'')
  assert.equal(await page.inputValue('#password'),'')
  assert.deepEqual(await page.evaluate(()=>Object.keys(localStorage)),['theme'])
  for(const width of [320,375,430,768,1024,1440]){
    await page.setViewportSize({width,height:820})
    for(const name of ['check','compare','generator','hash','audit','replace','extension']){
      await go(name)
      const overflow=await page.evaluate(()=>document.documentElement.scrollWidth-innerWidth)
      assert.ok(overflow<=0,name+': '+width+'px, overflow '+overflow+'px')
    }
  }
  assert.deepEqual(errors,[])
  console.log('7 pages × 6 widths, interaction flows, privacy and export OK')
} finally { await browser.close() }
