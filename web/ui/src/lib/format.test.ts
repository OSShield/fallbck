import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ago, bytes, clockTime, duration, hasLabel, parseLabels, parseQuery, schedule, withQualifier, zone } from './format.ts';

test('sizes and times', () => {
	assert.equal(bytes(0), '0 B');
	assert.equal(bytes(13314398618), '12.4 GB');
	assert.equal(bytes(undefined), '–');
	assert.equal(duration(252_000), '4m 12s');
	assert.equal(duration(3_660_000), '1h 01m');
	const now = Date.parse('2026-12-16T12:00:00Z');
	assert.equal(ago('2026-12-16T11:55:00Z', now), '5m ago');
	assert.equal(ago('2026-12-16T14:00:00Z', now), 'in 2h');
	assert.equal(ago('2026-12-16T12:00:01Z', now), '0s ago');
	assert.equal(ago(null, now), 'never');
	zone.timeZone = 'Europe/Stockholm';
	assert.equal(clockTime('2026-12-16T01:00:00Z'), '02:00');
});

test('schedules in words, unusual ones untouched', () => {
	for (const [cron, text] of [
		['', 'Manual'], ['0 2 * * *', 'Daily at 02:00'], ['0 * * * *', 'Hourly'], ['0 */6 * * *', 'Every 6 hours'],
		['*/15 * * * *', 'Every 15 minutes'], ['0 4 * * 0', 'Weekly, Sun 04:00'], ['30 1 1 * *', 'Monthly, day 1 01:30'],
		['@every 6h', 'Every 6h'], ['0 2 1 1 *', '0 2 1 1 *'], ['0 2,14 * * *', '0 2,14 * * *'], ['0 2 1 * 1', '0 2 1 * 1']
	]) assert.equal(schedule(cron), text);
});

test('filter syntax', () => {
	assert.deepEqual(parseQuery('web type:database label:"a b"'), [['', 'web'], ['type', 'database'], ['label', 'a b']]);
	assert.equal(withQualifier('web is:active', 'is', 'failing'), 'web is:failing');
	assert.equal(withQualifier('web agent:x', 'agent', ''), 'web');
	assert.equal(withQualifier('', 'agent', 'my host'), 'agent:"my host"');
	const labels = parseLabels('team=data, prod');
	assert.deepEqual(labels, { team: 'data', prod: '' });
	for (const l of ['team', 'data', 'team=data', 'prod']) assert.ok(hasLabel(labels, l));
	assert.ok(!hasLabel(labels, 'web'));
});
