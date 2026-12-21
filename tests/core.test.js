import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { hash } from '../src/hash.js'
import { estimate } from '../src/estimate.js'
import { generate, defaults, groups, alphabet, similar, randomBelow } from '../extension/generator.js'
import { parseList, parseRange, report, withBreach, checkBreach } from '../src/results.js'
import { phrase } from '../src/generate.js'

test('typical predictable strings stay weak despite class variety or length', () => {
  for (const text of ['123456', 'Password123!', 'P@ssw0rd2026!', 'Qwerty12345!', 'ПриветМир123!', 'Анастасия2007', 'Пароль123!', 'йцукенгшщз', 'Абракадабра!987', 'СамыйСложныйПароль123!', 'correct horse battery staple', '21.12.1999', '🔑'.repeat(26), 'ы'.repeat(128)]) {
    assert.ok(estimate(text).level <= 1, text)
  }
  assert.ok(estimate('01010101010101010101').patterns.includes('Повтор'))
  assert.ok(estimate('01.02.1998').patterns.includes('Дата'))
  assert.ok(estimate('йцукенгшщз').patterns.includes('Клавиатура'))
  assert.ok(estimate('P@ssw0rd2026!').patterns.includes('Замена букв'))
})
test('unrelated words and random strings can score well without a class checklist', () => {
  assert.ok(estimate('набросок-мята-зонт-кресло-лимон-руль').level >= 3)
  assert.equal(estimate('kX4$awQ!7hN3jm2W').level, 4)
  assert.equal(estimate('kX4$awQ!7hN3').level, 3)
  assert.ok(estimate('kX4$awQ').level <= 1)
})
test('no truncation and no input or matched fragments in the result', () => {
  assert.equal(estimate('😀'.repeat(128)).length, 128)
  assert.throws(() => estimate('😀'.repeat(129)), RangeError)
  assert.throws(() => estimate(''), RangeError)
  assert.deepEqual(Object.keys(estimate('Case-01')).sort(), ['breach','length','level','log','patterns'])
  assert.equal(estimate(' a b ').length, 5)
})
test('defaults apply to the real extension generator', () => {
  assert.equal(defaults.length,12)
  assert.equal(alphabet(defaults).length,4)
  for (let i=0; i<1000; i++) {
    const pw = generate()
    assert.equal(pw.length,12)
    assert.ok(![...pw].some(c => similar.includes(c)))
    for (const set of alphabet(defaults)) assert.ok([...pw].some(c => set.includes(c)))
  }
})
test('all nonempty combinations contain only selected characters and include every group', () => {
  for (let mask=1; mask<32; mask++) for (const exclude of [true,false]) for (const length of [8,12,64]) {
    const choices = Object.fromEntries(Object.keys(groups).map((k,i) => [k,Boolean(mask & (1<<i))]))
    const opt = {...choices,length,exclude}
    const pw = [...generate(opt)]
    assert.equal(pw.length,length)
    assert.ok(pw.every(c => alphabet(opt).join('').includes(c)))
    assert.ok(alphabet(opt).every(set => pw.some(c => set.includes(c))))
  }
  assert.throws(() => generate({length:7}), RangeError)
  assert.throws(() => generate({length:65}), RangeError)
  assert.throws(() => generate({digits:false,lower:false,upper:false,symbols:false}), RangeError)
  assert.throws(() => randomBelow(0), RangeError)
})
test('both phrase languages, separator, capitalization and optional digit', () => {
  for (const language of ['ru','en']) {
    const text = phrase({language, count:6, separator:'-', caps:true, digit:true})
    assert.equal(text.split('-').length,6)
    assert.equal(text.match(/\d/g).length,1)
    assert.ok(text.split('-').every(w => language === 'ru' ? /^[А-ЯЁ]/.test(w) : /^[A-Z]/.test(w)))
  }
})
test('HIBP distinguishes positive, negative, padding and errors', () => {
  const suffix = 'A'.repeat(35)
  assert.equal(parseRange(suffix+':0\r\n',suffix),0)
  assert.equal(parseRange(suffix+':42\r\n',suffix),42)
  assert.equal(parseRange('F'.repeat(35)+':1',suffix),0)
  assert.throws(() => parseRange('',suffix))
  assert.throws(() => parseRange('bad gateway',suffix))
  const r = estimate('kX4$awQ!7hN3jm2W')
  assert.equal(withBreach(r,1).level,0)
  assert.equal(withBreach(r,0).level,4)
  assert.equal(withBreach(r,'error').level,4)
})
test('only the prefix leaves in the opt-in range request', async t => {
  const sample = 'example for testing'
  const digest = createHash('sha1').update(sample).digest('hex').toUpperCase()
  t.mock.method(globalThis, 'fetch', async (url,opt) => {
    assert.equal(url,'https://api.pwnedpasswords.com/range/'+digest.slice(0,5))
    assert.equal(opt.headers['Add-Padding'],'true')
    assert.equal(opt.credentials,'omit')
    assert.equal(opt.body,undefined)
    return new Response(digest.slice(5)+':20')
  })
  assert.equal(await checkBreach(sample,new AbortController().signal),20)
})
test('list audit preserves spaces, line numbers and limits', () => {
  assert.deepEqual(parseList(' alpha beta \r\n\r\nd'), [{value:' alpha beta ',index:1},{value:'d',index:3}])
  assert.equal(parseList('alpha beta',true).length,2)
  assert.throws(() => parseList('a\n'.repeat(201)))
  assert.throws(() => parseList('1'.repeat(129)))
})
test('reports export aggregates only', () => {
  const password = 'ExampleSecret_3904'
  const input = {...estimate(password), password, token:'SensitivePart', index:23}
  for (const format of ['json','txt','html','csv']) {
    const data = report([input],format)
    assert.ok(!/ExampleSecret|3904|SensitivePart|token|password/i.test(data))
    assert.match(data,/23/)
  }
})
test('digest interoperability with Node across algorithms, formats and UTF-8 boundaries', async () => {
  for (const algo of ['MD5','SHA-1','SHA-256','SHA-512'])
    for (const text of ['', 'abc', 'Привет🔑', ...[55,56,63,64,65,1234].map(n=>'x'.repeat(n))])
      for (const format of ['hex','upper','base64']) {
        const expected = createHash(algo).update(text).digest(format === 'base64' ? 'base64' : 'hex')
        assert.equal(await hash(text,algo,format),format === 'upper' ? expected.toUpperCase() : expected)
      }
})

test('short local passphrases cannot get the highest rating from character length alone', () => {
  for (const language of ['ru','en']) {
    const sample = phrase({language, count:3, separator:'-', caps:true, digit:false})
    assert.ok(estimate(sample).level <= 3)
    assert.ok(estimate(sample).log < 11)
  }
})
