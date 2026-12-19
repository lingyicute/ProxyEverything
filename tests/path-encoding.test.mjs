import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const source = await readFile(new URL('../worker.js', import.meta.url), 'utf8');
const code = source + '\nexport { toProxyUrl as encodeTarget };';
const { encodeTarget } = await import('data:text/javascript;base64,' + Buffer.from(code).toString('base64'));

test('proxy paths match per-segment encoding', () => {
	const origin = 'https://proxy.example';
	const paths = ['/', '//a///b/', "/A-z_0.!~*'()/", '/a%2Fb/%25', '/中文/图.png'];
	for (let i = 32; i < 127; i++) paths.push('/a' + String.fromCharCode(i) + 'b');
	for (const path of paths) {
		const target = new URL('https://example.com' + path + '?v=1#x');
		const encoded = target.pathname.split('/').map(encodeURIComponent).join('/');
		assert.equal(encodeTarget(target.href, origin),
			origin + '/https%3A%2F%2Fexample.com' + encoded + target.search + target.hash);
	}
});
