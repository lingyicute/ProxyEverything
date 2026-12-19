import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { runInNewContext } from 'node:vm';

const source = await readFile(new URL('../worker.js', import.meta.url), 'utf8');
const code = source + '\nexport { getRootHtml as renderHome };';
const { renderHome } = await import('data:text/javascript;base64,' + Buffer.from(code).toString('base64'));
const html = renderHome();
const script = html.slice(html.lastIndexOf('(function(){', html.indexOf('var input=document')), html.lastIndexOf('</script>'));
const origin = 'https://proxy.example';

function submit(value) {
	let handler;
	const location = new URL(origin);
	const document = {
		querySelectorAll: () => [],
		getElementById: id => id === 'targetUrl' ? { value } : {
			addEventListener(type, fn) { if (type === 'submit') handler = fn; },
		},
	};
	runInNewContext(script, {
		URL, document, location, window: { __peBusy() {} }, setTimeout: fn => fn(),
	});
	handler({ preventDefault() {} });
	return location.href;
}

test('home preserves URL delimiters on direct entry and proxy link reuse', () => {
	for (const suffix of ['?', '#', '?#', '?#section', '?q=1#', '#a?b', '']) {
		const expected = origin + '/https%3A%2F%2Fexample.com/a%252Fb' + suffix;
		assert.equal(submit('example.com/a%2Fb' + suffix), expected);
		assert.equal(submit(expected), expected);
		assert.equal(submit(expected.slice(origin.length)), expected);
	}
});
