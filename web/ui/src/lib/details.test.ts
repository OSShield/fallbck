import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runBlocks } from './details.ts';

const titles = (d: unknown) => runBlocks(d).map((b) => b.title);

test('every job type renders from an empty manifest', () => {
	for (const type of ['database', 'kubernetes', 'pve', 'docker', 'm365', 'vcs', 'remote']) {
		assert.equal(titles({ type, manifest: {} }).length, 1, type); // only its summary
		assert.deepEqual(titles({ type }), [], type);
	}
	assert.deepEqual(titles({ type: 'filesystem' }), []);
	assert.deepEqual(titles(undefined), []);
});

test('units keep their error', () => {
	const blocks = runBlocks({ type: 'kubernetes', manifest: { partial: true, volumes: [{ namespace: 'db', pvc: 'data', status: 'failed', error: 'no space\nstack' }] } });
	assert.equal(blocks[1].title, 'Persistent volumes (0 of 1 done)');
	assert.deepEqual(blocks[1].table?.rows[0].at(-1), { bad: 'no space' });
});
