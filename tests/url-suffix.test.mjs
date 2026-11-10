import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const source = readFileSync(new URL('../worker.js', import.meta.url), 'utf8');
const code = Buffer.from(source + '\nexport { rewriteUrl as rewriteLink };');
const { rewriteLink } = await import(`data:text/javascript;base64,${code.toString('base64')}`);
const proxy = 'https://proxy.example';
const base = 'https://site.example/page?old=1';
const path = '/https%3A%2F%2Fsite.example/a';

test('preserve empty URL components across rewrite paths', () => {
	for (const suffix of ['', '?', '#', '?#', '?#part', '?q=%23#', '#part?x']) {
		assert.equal(rewriteLink('/a' + suffix, base, proxy), proxy + path + suffix);
		assert.equal(rewriteLink(proxy + '/a' + suffix, base, proxy), proxy + path + suffix);
		assert.equal(rewriteLink(path + suffix, base, proxy), path + suffix);
		assert.equal(rewriteLink('//proxy.example' + path + suffix, base, proxy), proxy + path + suffix);
	}
	assert.equal(rewriteLink('#', base, proxy), '#');
});
