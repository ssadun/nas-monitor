const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');

// server.js only serves /ui/*.js files named in UI_FILES; a script added to index.html but not to
// that list is answered with the login redirect and the page silently breaks.
test('every /ui script in index.html is served by server.js', () => {
  const root = path.join(__dirname, '..');
  const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
  const server = fs.readFileSync(path.join(root, 'server.js'), 'utf8');
  const listed = new Set([...server.slice(server.indexOf('UI_FILES = new Set(['), server.indexOf(']);', server.indexOf('UI_FILES'))).matchAll(/'([^']+\.js)'/g)].map((m) => m[1]));
  const used = [...html.matchAll(/<script[^>]+src="\/ui\/([^"?]+)"/g)].map((m) => m[1]);
  assert.ok(used.length > 10, 'expected index.html to load the /ui scripts');
  for (const f of used) assert.ok(listed.has(f), `${f} is loaded by index.html but missing from UI_FILES in server.js`);
});
