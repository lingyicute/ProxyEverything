import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const source = readFileSync(new URL('../worker.js', import.meta.url), 'utf8');
const code = Buffer.from(source + '\nexport { rewriteSrcset as candidates };');
const { candidates } = await import(`data:text/javascript;base64,${code.toString('base64')}`);
const rewrite = value => candidates(value, 'https://site.example/', 'https://proxy.example');
const root = 'https://proxy.example/https%3A%2F%2Fsite.example/';

test('preserve internal commas, trailing separators and spacing', () => {
	assert.equal(rewrite(' ,a,b,,,\t c 2x, d,'), ` ,${root}a%2Cb,,,\t ${root}c 2x, ${root}d,`);
	assert.equal(rewrite(',, \n,'), ',, \n,');
});

test('keep long comma runs inside data URLs', () => {
	const data = 'data:text/plain,' + ','.repeat(4096) + 'a';
	assert.equal(rewrite(`${data} 1x, b 2x`), `${data} 1x, ${root}b 2x`);
});
