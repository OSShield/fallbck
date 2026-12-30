import assert from 'node:assert/strict';
import { test } from 'node:test';
import { blank, fromRecord, hetzner, remoteEndpoint, remoteTestCommand, toPayload, type Remote } from './payload.ts';

const remote = (r: object): Remote => ({ ...blank().remotes, name: 'r', ...r });

test('a tenant sends only its own sign-in method', () => {
	const all = { ...blank().tenants, name: 't', tenant_id: 'c.com', client_id: 'x', secret: 's', secret_expires: '2027-01-31', certificate_pem: ' C ', key_pem: 'K' };
	const id = { name: 't', labels: {}, tenant_id: 'c.com', client_id: 'x' };
	assert.deepEqual(toPayload('tenants', all), { ...id, auth_method: 'secret', secret: 's', secret_expires: '2027-01-31T00:00:00Z' });
	assert.deepEqual(toPayload('tenants', { ...all, auth_method: 'certificate' }), { ...id, auth_method: 'certificate', certificate_pem: 'C', key_pem: 'K' });
	assert.deepEqual(toPayload('tenants', { ...all, auth_method: 'agent' }), { ...id, auth_method: 'agent' });
});

test('a git connection sends a token or an App, never both', () => {
	const all = { ...blank().git, name: 'g', provider: 'github', base_url: 'https://github.com', token: 't', token_expires: '2027-01-31', app_id: 1, installation_id: 2, app_key: 'K' };
	const token = toPayload('git', all);
	assert.equal(token.token, 't');
	assert.equal(token.token_expires, '2027-01-31T00:00:00Z');
	assert.ok(!('app_key' in token) && !('app_id' in token));
	const app = toPayload('git', { ...all, auth_type: 'github_app' });
	assert.deepEqual([app.app_id, app.installation_id, app.app_key], [1, 2, 'K']);
	assert.ok(!('token' in app) && !('token_expires' in app));
	// Only GitHub has Apps, whatever was picked before the provider changed
	assert.equal(toPayload('git', { ...all, auth_type: 'github_app', provider: 'gitlab' }).auth_type, 'token');
	const cleared = toPayload('git', { ...all, clear_token: true });
	assert.deepEqual([cleared.token, cleared.clear_token, cleared.token_expires], ['', true, undefined]);
});

test('a remote sends only the fields and credentials of its backend', () => {
	const all = remote({
		provider: 'Minio', region: 'eu', endpoint: 'https://e', path_style: true, account: 'a', host: 'h', port: 22, user: 'u', domain: 'D', known_hosts: ['k'], url: 'https://w',
		secrets: { access_key_id: 'ak', secret_access_key: 'sk', account_key: 'acc', sas_url: 'sas', password: 'p ', key_pem: 'pem', bearer_token: 'b' }
	});
	const want: Record<string, object> = {
		s3: { provider: 'Minio', region: 'eu', endpoint: 'https://e', path_style: true, secrets: { access_key_id: 'ak', secret_access_key: 'sk' } },
		azureblob: { account: 'a', endpoint: 'https://e', secrets: { account_key: 'acc', sas_url: 'sas' } },
		azurefiles: { account: 'a', endpoint: 'https://e', secrets: { account_key: 'acc', sas_url: 'sas' } },
		sftp: { host: 'h', port: 22, user: 'u', known_hosts: ['k'], secrets: { password: 'p ', key_pem: 'pem' } },
		smb: { host: 'h', port: 22, user: 'u', domain: 'D', secrets: { password: 'p ' } },
		ftp: { host: 'h', port: 22, user: 'u', tls: 'explicit', secrets: { password: 'p ' } },
		webdav: { url: 'https://w', vendor: 'other', user: 'u', secrets: { password: 'p ', bearer_token: 'b' } }
	};
	for (const [backend, fields] of Object.entries(want))
		assert.deepEqual(toPayload('remotes', { ...all, backend }), { name: 'r', labels: {}, backend, auth_method: 'stored', ...fields }, backend);
	assert.ok(!('secrets' in toPayload('remotes', { ...all, auth_method: 'agent' })));
});

test('an unchanged record goes back without a credential', () => {
	const s = fromRecord('remotes', { id: '1', name: 'nas', backend: 'smb', auth_method: 'stored', host: 'nas', has_secret: true, jobs: 2, labels: null, created_at: 'x' });
	assert.deepEqual([s.jobs, s.has_secret, s.labels], [2, true, {}]);
	assert.deepEqual(toPayload('remotes', s), { name: 'nas', labels: {}, backend: 'smb', auth_method: 'stored', host: 'nas' });
	const t = fromRecord('tenants', { name: 't', auth_method: 'secret', has_secret: true, secret_expires: '2027-01-31T00:00:00Z' });
	assert.equal(t.secret_expires, '2027-01-31');
	assert.equal(toPayload('tenants', t).secret, '');
});

test('where a remote is', () => {
	assert.equal(remoteEndpoint({ backend: 's3', region: 'eu-north-1' }), 'AWS eu-north-1');
	assert.equal(remoteEndpoint({ backend: 'azureblob', account: 'contoso' }), 'contoso');
	assert.equal(remoteEndpoint({ backend: 'sftp', host: 'nas', port: 23 }), 'nas:23');
	assert.deepEqual(hetzner('u123-sub1'), { host: 'u123.your-storagebox.de', port: 23 });
	assert.equal(hetzner('root'), undefined);
});

test('the test command quotes for the shell', () => {
	assert.equal(remoteTestCommand(remote({ backend: 's3', region: 'eu-north-1' })),
		'fallbck-agent remote profile create --name test --backend s3 --endpoint aws --access-key-id <access key id> --ask-secret\n' +
		'fallbck-agent remote profile test --name test --root <bucket> --region eu-north-1');
	assert.equal(remoteTestCommand(remote({ backend: 'sftp', auth_method: 'agent', host: 'nas', user: "o'b $(id)", known_hosts: ['ssh-ed25519 AAAA'] })),
		"fallbck-agent remote profile test --name <profile> --root <path> --user 'o'\\''b $(id)' --host-key 'ssh-ed25519 AAAA'");
	assert.match(remoteTestCommand(remote({ backend: 'ftp', host: 'h', user: 'u', tls: 'implicit' })), /--endpoint h:990 .*--tls implicit --user u$/s);
});
