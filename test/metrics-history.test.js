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
