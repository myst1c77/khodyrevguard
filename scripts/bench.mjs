import { estimate } from '../src/estimate.js'
import { generate } from '../extension/generator.js'
import { performance } from 'node:perf_hooks'

for (const length of [12,16,64,128]) {
  const samples = Array.from({length:220}, () => generate({length:Math.min(length,64)}) +
    (length === 128 ? generate({length:64}) : ''))
  const timings = samples.map(text => {
    const start = performance.now()
    estimate(text)
    return performance.now() - start
  }).slice(20).sort((a,b) => a-b)
  console.log(length + ' символов · медиана ' + timings[99].toFixed(3) + ' мс · p95 ' +
    timings[189].toFixed(3) + ' мс · 200 оценок за ' + timings.reduce((sum,t) => sum+t,0).toFixed(1) + ' мс')
}
