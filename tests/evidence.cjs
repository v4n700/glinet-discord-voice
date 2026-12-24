'use strict'
const fs = require('node:fs')
const path = require('node:path')
const { createHash } = require('node:crypto')
const assert = require('node:assert/strict')
const read = file => fs.readFileSync(path.join(__dirname, '..', file), 'utf8').replace(/\r\n/g, '\n')
const sha256 = value => createHash('sha256').update(value).digest('hex')
const script = read('reference/flint.sh')
const csv = read('evidence/voice-trial.csv')
assert.equal(sha256(script), 'bc0e1d8b3930c586c39bb7a4db3af50ed33b6ee51b4d775b6c6955b025db15a1')
assert.equal(sha256(csv), 'fecfb68bc33ba087d02a511b06f6c744d8d08c0d46ed5175ab9b03eab571c08f')
const [header, ...lines] = csv.trim().split('\n')
assert.equal(header, 'elapsed_s,remaining_s,matched,awg_out,awg_in,other_out,candidates')
assert.equal(lines.length, 36)
let previous = [0, 180, 0, 0, 0, 0, 0]
for (const line of lines) {
  const values = line.split(',').map(Number)
  assert.equal(values.length, previous.length)
  assert.ok(values.every(value => Number.isSafeInteger(value) && value >= 0))
  const [elapsed, left, matched, sent, received, other, candidates] = values
  assert.ok(elapsed > previous[0] && left === previous[1] - 5)
  assert.ok(sent >= previous[3] && received >= previous[4] && candidates >= previous[6])
  assert.equal(matched, sent)
  assert.equal(other, 0)
  assert.ok(candidates >= matched)
  previous = values
}
assert.deepEqual(previous, [181, 0, 83, 83, 206, 0, 83])
console.log('PASS: unchanged prototype and 36 recorded samples. AWG 83 out, 206 in, other out 0.')

// Separate physical trial of the packaged service. Keep the prototype series intact.
const trial = read('evidence/flint2-0.1.0-1.csv')
assert.equal(sha256(trial), '17cdbe4080bb8969b4f025c815f3497e3015344dcfb4fd43729675b96f8fc499')
const [fields, ...rows] = trial.trim().split('\n')
assert.equal(fields, 'elapsed_s,candidates,discoveries,marked,awg_out,awg_in,other_out,flows')
assert.equal(rows.length, 118)
let last = Array(8).fill(0)
let peak = 0
for (const row of rows) {
  const v = row.split(',').map(Number)
  assert.equal(v.length, 8)
  assert.ok(v.every(n => Number.isSafeInteger(n) && n >= 0))
  const [elapsed, candidates, discoveries, marked, out, , other, flows] = v
  assert.ok(elapsed > last[0] && elapsed - last[0] <= 6)
  assert.ok(v.slice(1, 7).every((n, i) => n >= last[i + 1]))
  assert.ok(discoveries <= marked && marked <= candidates)
  assert.equal(out, marked)
  assert.equal(other, 0)
  if (elapsed === 153) assert.deepEqual(v.slice(1), [1, 0, 0, 0, 0, 0, 0])
  if (elapsed >= 394) assert.equal(flows, 0)
  peak = Math.max(peak, flows)
  last = v
}
assert.equal(peak, 6)
assert.deepEqual(last, [589, 33, 6, 32, 32, 22, 0, 0])
console.log('PASS: physical IPK trial, 118 samples. AWG 32 out, 22 in, other out 0.')
