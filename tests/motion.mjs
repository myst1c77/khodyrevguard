import { chromium } from 'playwright-core'
import assert from 'node:assert/strict'

const url = process.env.KG_URL || 'http://127.0.0.1:43129/'
const browser = await chromium.launch({executablePath: process.env.CHROME_BIN})
const widths = [320, 375, 390, 740, 768, 891, 1024, 1366]

async function track(page, selectors) {
  await page.evaluate(keys => {
    const targets = keys.map(key => document.querySelector(key))
    const dimensions = () => targets.map(el => {
      const {x,y,width,height} = el.getBoundingClientRect()
      return [x,y,width,height]
    })
    const initial = dimensions()
    const delta = Object.fromEntries(keys.map(key => [key,0]))
    let frame, count = 0, missing = 0, hadScore = false
    function sample() {
      count++
      dimensions().forEach((box,i) => {
        delta[keys[i]] = Math.max(delta[keys[i]], ...box.map((n,j) => Math.abs(n - initial[i][j])))
      })
      const check = document.querySelector('#check')
      const hasScore = !!document.querySelector("#grade span").textContent
      if (!document.querySelector("#password").value) hadScore = false
      if (!check.hidden && hadScore && !hasScore) missing++
      if (hasScore) hadScore = true
      frame = requestAnimationFrame(sample)
    }
    sample()
    window.endSample = () => {
      cancelAnimationFrame(frame)
      return {delta, count, missing}
    }
  },selectors)
}

async function finish(page, width, name) {
  const {delta, count, missing} = await page.evaluate(() => window.endSample())
  console.log(width, name, count, 'frames, max displacement', Math.max(...Object.values(delta)), 'px')
  assert.ok(count > 5)
  assert.equal(missing,0,'score temporarily cleared while editing')
  for (const [selector,px] of Object.entries(delta))
    assert.ok(px <= 0.5, width + ' ' + selector + ' changed by ' + px + ' px')
}

async function run(width) {
  const page = await browser.newPage({viewport:{width,height:820},
    reducedMotion:width === 375 ? 'reduce' : 'no-preference'})
  page.setDefaultTimeout(6000)
  const errors = []
  page.on('pageerror', e => errors.push(e.message))
  try {
    await page.goto(url)
    await page.waitForSelector('#password')
    await page.evaluate(() => document.fonts.ready)
    await page.fill('#password','P')
    await page.waitForSelector('#save:enabled')
    const selectors = ['.analyzer','.field','#password','.meter','.gauge','.breakdown','#summary','#models','.tools','footer']
    await track(page, selectors)
    await page.keyboard.type('assword123!',{delay:12})
    await page.keyboard.type('abXY#9',{delay:74})
    for (let i=0; i<5; i++) await page.keyboard.press('Backspace',{delay:16})
    for (const sample of ['йцукенгшщз','a'.repeat(128),'P@ssw0rd2026!','kX4$awQ!7hN3jm2W']) {
      await page.fill('#password',sample)
      await page.waitForSelector('#save:enabled')
    }
    assert.equal(await page.textContent('#grade span'),'4')
    await finish(page,width,'typing')
    await track(page,selectors)
    await page.fill('#password','')
    assert.ok(await page.isDisabled('#save'))
    await page.waitForTimeout(140)
    await page.fill('#password','123')
    await page.waitForSelector('#save:enabled')
    await page.waitForTimeout(140)
    await finish(page,width,'clear')
    await page.click('[href="#compare"]')
    await page.fill('#second','XYZ123')
    await page.fill('#first','P')
    await page.waitForFunction(()=>document.querySelectorAll('#pairs .result button:enabled').length === 2)
    await page.focus('#first')
    await track(page,['#pairs','#pairs [data-field="first"]','#pairs [data-field="second"]','#winner'])
    await page.keyboard.type('@ssw0rd2026!',{delay:35})
    await page.fill('#first','P@ssw0rd2026!йцукенгшщзabcabcabc123456789')
    await page.waitForTimeout(160)
    await finish(page,width,'compare')
    assert.deepEqual(errors,[])
  } finally { await page.close() }
}
try {
  for (let i=0; i<widths.length; i+=4) await Promise.all(widths.slice(i,i+4).map(run))
} finally { await browser.close() }
