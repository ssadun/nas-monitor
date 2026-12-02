const test = require('node:test');
const assert = require('node:assert');
const { daysUntilFull } = require('../modules/metrics-history.js');

const DAY = 86400000;
const mk = (days, perDay) => Array.from({ length: days * 24 }, (_, i) => ({ t: i * 3600000, used: 100 + (i / 24) * perDay, total: 1000 }));

test('daysUntilFull: linear growth', () => {
  const list = mk(5, 10); // +10 per day, 5 days of hourly samples
  const now = list[list.length - 1].t;
  const used = list[list.length - 1].used;
  assert.strictEqual(daysUntilFull(list, now), Math.round((1000 - used) / 10));
});

test('daysUntilFull: too little history, flat or shrinking usage', () => {
  assert.strictEqual(daysUntilFull(mk(1, 10), 24 * 3600000), null);
  const flat = mk(5, 0); assert.strictEqual(daysUntilFull(flat, flat[flat.length - 1].t), null);
  const down = mk(5, -10); assert.strictEqual(daysUntilFull(down, down[down.length - 1].t), null);
});

test('record averages cpu/mem over the hour and seriesTrend returns them', () => {
  const m = require('../modules/metrics-history.js');
  const sum = (memUsed) => ({ diskTotal: 1000, diskUsed: 100, memTotal: 100, memUsed });
  const t0 = Date.now() + 5 * 3600000 * 24; // after any sample already on disk
  m.record(sum(20), t0, 10);                       // first sample of the run
  m.record(sum(40), t0 + 600000, 30);               // inside the hour: only accumulates
  m.record(sum(60), t0 + 3600000 + 1, 50);          // next hour: stores avg of 40, 60 / 30, 50
  const s = m.seriesTrend('mem', t0 + 3600000 + 2);
  assert.ok(s.points.length >= 2);
  assert.strictEqual(s.points[s.points.length - 1].pct, 50);
  assert.strictEqual(m.seriesTrend('cpu', t0 + 3600000 + 2).points.at(-1).pct, 40);
});
