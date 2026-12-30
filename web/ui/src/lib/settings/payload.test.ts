import assert from 'node:assert/strict';
import { test } from 'node:test';
import { aclPath, blankTarget, describe, fromTarget, targetPayload, tokenState } from './payload.ts';

test('an unchanged datastore keeps its token, ring and recovery key', () => {
	const s = fromTarget({ id: '1', name: 'pbs', target_type: 'pbs', endpoint: 'https://p:8007', datastore: 'main', tls_verify: false, pxar_format: 'v2', encryption_mode: 'encrypt', key_ring_id: 'r', master_public_key: 'PEM', has_token: true, labels: null });
	const p = targetPayload(s);
	assert.deepEqual(p, { name: 'pbs', target_type: 'pbs', endpoint: 'https://p:8007', datastore: 'main', namespace: '', fingerprint: '', tls_verify: false, pxar_format: 'v2', encryption_mode: 'encrypt', key_ring_id: 'r', labels: {}, auth_token: '' });
	assert.ok(!('master_public_key' in p));
});

test('the ring only goes along with encryption', () => {
	assert.ok(!('key_ring_id' in targetPayload({ ...blankTarget, key_ring_id: 'r' })));
	assert.ok(!('key_ring_id' in targetPayload({ ...blankTarget, encryption_mode: 'encrypt' })));
});

test('ACL path like the server builds it', () => {
	assert.equal(aclPath({ datastore: 'main', namespace: '' }), '/datastore/main');
	assert.equal(aclPath({ datastore: 'main', namespace: '/hosts/web/' }), '/datastore/main/hosts/web');
});

test('token states', () => {
	assert.equal(tokenState(null)[0], 'Not checked yet');
	assert.equal(tokenState({ status: 'ok' })[1], 'good');
	assert.equal(tokenState({ status: 'missing' })[1], 'bad');
	assert.equal(tokenState({ status: 'error', error: 'no route' })[2], 'no route');
});

test('selectors in words', () => {
	assert.equal(describe([]), 'Matches everything.');
	assert.equal(
		describe([{ key: 'team', op: 'in', values: ['web'] }, { key: 'env', op: 'in', values: ['a', 'b'] }, { key: 'x', op: 'notin', values: ['c'] }, { key: 'y', op: 'exists' }, { key: 'z', op: '!' }]),
		'team is web and env is one of a, b and x is not c (or missing) and has y and has no z'
	);
});
