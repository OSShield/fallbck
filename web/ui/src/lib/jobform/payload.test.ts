import assert from 'node:assert/strict';
import { test } from 'node:test';
import { blank, dailyCron, fromJob, fromPairs, pairs, scheduleKind, toPayload } from './payload.ts';

// Each fixture is what the old UI's buildJobPayload/buildK8sPayload sends for that type
const common = (job_type: string) => ({
	name: 'web-01 nightly', agent_id: 'a1', target_id: 't1', job_type, schedule_cron: '0 2 * * *', enabled: true, direct_pbs: false,
	backup_id: '', labels: { team: 'web' }, backup_paths: [], exclude_paths: [], one_file_system: false
});

const fixtures: [string, Record<string, unknown>, { agentType?: string; vcsProvider?: string }?][] = [
	['files', { ...common('filesystem'), backup_paths: ['/etc', '/srv'], exclude_paths: ['*.tmp'], one_file_system: true, backup_id: 'web-01' }],
	['pve', { ...common('pve'), pve_config: { data_paths: ['/var/lib/vz'], exclude_paths: [], include_root_home: true, include_guest_images: false } }],
	['docker', { ...common('docker'), docker_config: { exclude_containers: ['buildkit*'], exclude_volumes: [], pause_containers: ['postgres'], exclude_paths: [], host_paths: ['/opt/compose'], images: 'local', include_unused_volumes: true, include_stopped: false } }],
	['m365', { ...common('m365'), m365_config: {
		tenant_id: 'm1', workloads: { mailboxes: true, onedrive: false, sites: true, teams: true, entra: true },
		users: { groups: [], include: ['*@contoso.com'], exclude: [], shared: true, unlicensed: false }, sites: { include: [], exclude: [] }, teams: { include: [], exclude: [] },
		mail_folder_excludes: ['Deleted Items', 'Junk Email', 'Conversation History'], exclude_types: [], exclude_paths: [], concurrency: 4, backup_id: '', profile: ''
	} }],
	['remote', { ...common('remote'), remote_config: { remote_id: 'r1', roots: ['photos'], include: [], exclude: ['*.part'], split: 'per_root', backup_id: '', profile: 'minio' } }],
	['postgres', { ...common('database'), db_config: {
		engine: 'postgres', host: 'db01', port: 5432, user: 'backup', profile: '', tls: { mode: 'require', ca_file: '' }, databases: ['app'], exclude_databases: [],
		compression: 'none', backup_id: '', postgres: { mode: 'dump', format: 'custom', role_passwords: 'auto', globals: true, extra_dump_args: [] }
	} }],
	['mssql', { ...common('database'), db_config: {
		engine: 'mssql', host: 'sql01\\prod', port: 0, user: '', profile: '', tls: { mode: '', ca_file: '' }, databases: [], exclude_databases: [], compression: 'none', backup_id: '',
		mssql: { mode: 'auto', full_every_days: 7, include_log: true, compression: false, copy_only: false, backup_dir: 'D:\\SQLBackup', agent_dir: '' }
	} }],
	['database on a cluster agent', { ...common('database'), db_config: {
		engine: 'mysql', host: '', port: 0, user: 'root', profile: '', tls: { mode: '', ca_file: '' }, databases: [], exclude_databases: [], compression: 'gzip', backup_id: '',
		mysql: { single_transaction: true, include_binlogs: false, per_database: true, extra_dump_args: [] },
		kubernetes: { namespace: 'shop', service: 'mysql', secret_name: 'mysql-auth', password_key: 'password', user_key: '', tools_image: '' }
	} }, { agentType: 'kubernetes' }],
	['kubernetes', { ...common('kubernetes'), k8s_config: {
		namespaces: { include: ['app-*'], exclude: [] }, label_selector: '', resources: { exclude_extra: [], include_secrets: true },
		volumes: { mode: 'all', label_selector: '', skip_label_selector: 'fallbck.io/skip-backup=true', namespaces: null, storage_classes: [], exclude_storage_classes: [],
			snapshot_class_overrides: { 'ceph-rbd': 'ceph-rbd-snap' }, allow_live_fallback: true, continue_on_error: true, parallelism: 2, snapshot_timeout: '10m', volume_timeout: '' }
	} }],
	['gitlab', { ...common('vcs'), vcs_config: {
		connection_id: 'c1', workloads: { lfs: true, wiki: true, metadata: false }, concurrency: 0, profile: '', backup_id: '',
		groups: ['platform'], exclude: [], include_subgroups: true, archived: false, forks: true, max_repo_size: 2 * 2 ** 30
	} }, { vcsProvider: 'gitlab' }],
	['github', { ...common('vcs'), vcs_config: {
		connection_id: 'c2', workloads: { lfs: true, wiki: false, metadata: true }, concurrency: 4, profile: '', backup_id: '',
		groups: ['octo-org'], exclude: [], archived: true, forks: false, max_repo_size: 0, repositories: [], starred: true, gists: { own: true, starred: false, users: [], ids: [] }
	} }, { vcsProvider: 'github' }],
	['plain git', { ...common('vcs'), vcs_config: {
		connection_id: 'c3', workloads: { lfs: true, wiki: false, metadata: false }, concurrency: 0, profile: '', backup_id: '', repositories: ['https://git.example.com/team/app.git']
	} }, { vcsProvider: 'git' }]
];

test('a stored job saves back unchanged, for every type', () => {
	for (const [name, job, ctx] of fixtures) {
		// What the API returns: an id, read-only extras and nulls for the other types
		const stored = { ...job, id: 'j1', source: 'summary', next_run_at: '2026-12-20T01:00:00Z', db_config: null, k8s_config: null, vcs_config: null, ...job };
		assert.deepEqual(toPayload(fromJob(stored), ctx), job, name);
	}
});

test('a new job gets only its own config', () => {
	const s = blank();
	s.job_type = 'docker';
	const p = toPayload(s);
	assert.ok(p.docker_config);
	assert.equal(['db_config', 'k8s_config', 'pve_config', 'm365_config', 'vcs_config', 'remote_config'].filter((k) => k in p).length, 0);
});

test('database password is write-only', () => {
	const s = fromJob({ job_type: 'database', db_config: { engine: 'postgres', has_password: true } });
	let dc = toPayload(s).db_config as Record<string, unknown>;
	assert.ok(!('password' in dc) && !('clear_password' in dc) && !('has_password' in dc), 'blank keeps the stored password');
	s.db_config.password = 'secret';
	dc = toPayload(s).db_config as Record<string, unknown>;
	assert.equal(dc.password, 'secret');
	s.db_config.password = '';
	s.db_config.clear_password = true;
	assert.equal((toPayload(s).db_config as Record<string, unknown>).clear_password, true);
});

test('cluster database jobs drop agent-side profile and CA file; others drop the pod settings', () => {
	const s = fromJob({ job_type: 'database', db_config: { engine: 'postgres', profile: 'pg', tls: { mode: 'verify-ca', ca_file: '/ca.pem' }, kubernetes: { namespace: 'db' } } });
	const k8s = toPayload(s, { agentType: 'kubernetes' }).db_config as any;
	assert.deepEqual([k8s.profile, k8s.tls, k8s.kubernetes.namespace], ['', { mode: 'verify-ca', ca_file: '' }, 'db']);
	const host = toPayload(s, { agentType: 'filesystem' }).db_config as any;
	assert.deepEqual([host.profile, host.tls.ca_file, 'kubernetes' in host], ['pg', '/ca.pem', false]);
});

test('zero means the default where the server treats it so', () => {
	const s = fromJob({ db_config: { mssql: { full_every_days: 0 } }, k8s_config: { volumes: { parallelism: 0 } } });
	assert.deepEqual([s.db_config.mssql.full_every_days, s.k8s_config.volumes.parallelism], [7, 2]);
});

test('volume namespaces only when set', () => {
	const s = blank();
	s.job_type = 'kubernetes';
	assert.equal((toPayload(s).k8s_config as any).volumes.namespaces, null);
	s.k8s_config.volumes.namespaces.include = ['app-*'];
	assert.deepEqual((toPayload(s).k8s_config as any).volumes.namespaces, { include: ['app-*'], exclude: [] });
});

test('schedule buttons and pairs', () => {
	for (const [cron, kind] of [['', ['manual', '02:00']], ['0 * * * *', ['hourly', '02:00']], ['30 4 * * *', ['daily', '04:30']], ['0 2 * * 1-5', ['cron', '02:00']], ['@every 6h', ['cron', '02:00']]] as const)
		assert.deepEqual(scheduleKind(cron), kind, cron);
	assert.equal(dailyCron('04:30'), '30 4 * * *');
	assert.deepEqual(fromPairs(pairs({ a: 'b', 'c-d': 'e=f' })), { a: 'b', 'c-d': 'e=f' });
	assert.deepEqual(fromPairs(['=x', 'no-equals', ' k = v ']), { k: 'v' });
});
