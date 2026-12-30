import assert from 'node:assert/strict';
import test from 'node:test';
import { install, platforms } from './install.ts';

test('every platform enrolls with the token and server', () => {
	for (const [p] of platforms)
		for (const db of [false, true]) {
			const s = install(p, db, 'https://fb.example', 'TOK-1');
			const main = s.filter((x) => !x.alt).map((x) => x.code).join('\n');
			assert.match(main, /TOK-1/, `${p} db=${db}`);
			assert.match(main, /https:\/\/fb\.example/, `${p} db=${db}`);
			assert.doesNotMatch(s.map((x) => x.code + (x.text ?? '')).join('\n'), /undefined/, `${p} db=${db}`);
		}
});

test('database hosts get the client tools', () => {
	assert.match(install('debian', true, 'u', 't').map((x) => x.code).join('\n'), /--type database[\s\S]*fallbck-agent tools/);
	assert.match(install('docker', true, 'u', 't')[0].code, /agent:tools/);
	assert.doesNotMatch(install('debian', false, 'u', 't').map((x) => x.code).join('\n'), /--type database/);
});
