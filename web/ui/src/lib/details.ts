// What a finished run reports about itself (run.details), as plain blocks that
// Blocks.svelte renders. One function per job type; every field may be missing.
import { bytes, dateTime } from './format.ts';

export type Cell = string | { code: string } | { status: string } | { bad: string };
export interface Block {
	title: string;
	note?: string;
	facts?: [string, Cell][];
	chips?: string[];
	table?: { head: string[]; rows: Cell[][] };
	list?: string[];
	code?: string;
}

type Json = any;
const arr = (v: Json): Json[] => (Array.isArray(v) ? v : []);
const str = (v: Json) => (v == null || v === '' ? '–' : String(v));
const code = (v: Json): Cell => (v == null || v === '' ? '–' : { code: String(v) });
const yes = (v: Json) => (v ? 'Yes' : 'No');
const short = (v: Json) => code(v && String(v).slice(0, 12));
const join = (v: Json) => arr(v).join(', ') || '–';
const line = (v: string) => v.split('\n')[0].slice(0, 200);
const status = (s: string): Cell => ({ status: s });
/** Errors and notes of one unit */
const notes = (error: Json, ...more: Json[]): Cell =>
	error ? { bad: [error, ...more].filter(Boolean).map((n) => line(String(n))).join(' · ') } : more.filter(Boolean).map((n) => line(String(n))).join(' · ') || '–';

const table = (title: string, head: string[], rows: Cell[][]): Block[] => (rows.length ? [{ title, table: { head, rows } }] : []);
const list = (title: string, items: Json): Block[] => (arr(items).length ? [{ title, list: arr(items).map(String) }] : []);
const chips = (title: string, items: Json): Block[] => (arr(items).length ? [{ title, chips: arr(items).map(String) }] : []);
/** Facts without an empty value */
const facts = (title: string, pairs: [string, Cell][]): Block[] => [{ title, facts: pairs.filter(([, v]) => v !== '') }];

const restore = (r: Json): Block[] =>
	arr(r?.commands).length
		? [{ title: 'Restore', note: [r.summary, r.script && `The full runbook is in the archive as ${r.script}.`].filter(Boolean).join(' '), code: r.commands.join('\n') }]
		: [];
const collectors = (m: Json) =>
	table('Collectors that failed', ['Collector', 'Source', 'Error'], arr(m.collected).filter((c) => c.error).map((c) => [str(c.name), code(c.command ?? c.endpoint), { bad: c.error }]));
const layout = (m: Json, archive: string) => [
	...table(`Archive layout (${m.snapshot?.archive ?? archive})`, ['Archive entry', 'Source', 'Kind'], arr(m.entries).map((e) => [code(e.name), code(e.source), str(e.kind)])),
	...chips('Excludes', m.excludes)
];

const types: Record<string, (m: Json) => Block[]> = {
	database(m) {
		const { server = {}, postgres, mysql, mssql, mongodb } = m;
		const base = postgres?.basebackup;
		const log = mysql?.binlog;
		const at = (p: Json): Cell => (p ? { code: `${p.file}:${p.position}` } : '');
		return [
			...facts('Database server', [
				['Engine', str(m.engine)], ['Version', str(server.version)],
				['Host', str(server.host && server.host + (server.port ? ':' + server.port : ''))],
				['Flavor', server.flavor ?? ''], ['Replica', server.is_replica ? 'Yes' : '']
			]),
			...table('Databases', ['Database', 'Format', 'Size', 'SHA-256', 'Duration'],
				arr(m.databases).map((d) => [str(d.name), str(d.format), bytes(d.size_bytes), short(d.sha256), d.duration_ms ? (d.duration_ms / 1000).toFixed(1) + 's' : '–'])),
			...(base ? facts('PostgreSQL base backup', [
				['Mode', str(postgres.mode)], ['Timeline', str(base.timeline)], ['Compression', str(base.compression)],
				['WAL start', code(base.wal_start_lsn)], ['WAL end', code(base.wal_end_lsn)],
				['WAL files', [base.wal_start_file, base.wal_end_file].filter(Boolean).join(' … ')]
			]) : []),
			...(mysql ? facts('MySQL dump', [
				['Flavor', mysql.flavor ?? ''], ['Layout', mysql.per_database ? 'One file per database' : 'One file for all databases'],
				['Dump files', String(arr(mysql.dump_files).length)], ['Single transaction', yes(mysql.single_transaction)]
			]) : []),
			...(log ? facts('MySQL binary logs', [
				['Enabled', yes(log.enabled)], ['Position', log.file ? at(log) : ''], ['GTID', log.gtid ? code(log.gtid) : ''],
				['Covers from', at(log.covers_from)], ['Covers to', at(log.covers_to)], ['Files', String(arr(log.files).length)],
				['Chain gap', log.chain_gap ? 'Yes' : ''], ['Chain reset', log.chain_reset ? 'Yes' : '']
			]) : []),
			...(mssql ? [
				...facts('SQL Server', [
					['Edition', str(mssql.edition)], ['Mode', str(mssql.mode)], ['Backup directory', code(mssql.backup_dir)],
					['Directory on the agent', mssql.agent_dir ? code(mssql.agent_dir) : ''], ['Compression', mssql.compression ? 'Native' : 'None'],
					['Checksum', yes(mssql.checksum)], ['Copy-only', mssql.copy_only ? 'Yes' : '']
				]),
				...table('SQL Server backup sets', ['Database', 'Type', 'Recovery', 'First LSN', 'Last LSN', 'Size', 'Set', 'Why this type'],
					arr(mssql.backup_sets).map((b) => [str(b.database), str(b.type), str(b.recovery_model), code(b.first_lsn), code(b.last_lsn), bytes(b.compressed_bytes || b.backup_bytes || 0), short(b.backup_set_uuid), str(b.reason)])),
				...table('Skipped databases', ['Database', 'Reason'], arr(mssql.skipped).map((s) => [str(s.database), str(s.reason)]))
			] : []),
			...(mongodb ? facts('MongoDB', [
				['Oplog', mongodb.oplog ? 'Captured' : 'No'], ['Read preference', mongodb.read_preference ?? ''],
				['Databases', arr(mongodb.databases).join(', ')], ['Per database', yes(mongodb.per_database)]
			]) : []),
			...list('Notes', m.notes), ...list('Warnings', m.warnings), ...restore(m.restore)
		];
	},

	kubernetes(m) {
		const res = m.resources ?? {};
		const vols = arr(m.volumes);
		const done = vols.filter((v) => v.status === 'completed').length;
		const volumes = table(`Persistent volumes (${done} of ${vols.length} done)`, ['PVC', 'Mode', 'Consistency', 'Status', 'Uploaded', 'Snapshot', 'Notes'],
			vols.map((v) => [`${v.namespace}/${v.pvc}`, str(v.mode), str(v.consistency), status(v.status), bytes(v.bytes_uploaded), code(v.snapshot_id?.split('/').pop()), notes(v.error, v.note)]));
		if (m.partial)
			return [
				{ title: 'Incomplete run', note: 'The run ended before the API resources and the manifest were uploaded, so there is no resources snapshot for it. Each volume marked as succeeded is a normal PBS snapshot in its own group and can be restored.' },
				...volumes
			];
		return [
			...facts('Cluster', [
				['Cluster', str(m.generator?.cluster)], ['Server version', str(m.kubernetes?.server_version)],
				['CSI snapshots', m.kubernetes?.snapshot_crd ? 'Available' : 'Not available'], ['Secrets included', yes(res.secrets_included)]
			]),
			...volumes,
			...chips('Namespaces', res.namespaces),
			...table('API resources', ['Group/resource', 'Count'], Object.entries(res.counts ?? {}).sort().map(([k, n]) => [code(k), String(n)])),
			...chips('Excluded types', res.excluded),
			...chips('API groups that could not be listed', res.failed_groups),
			...list('Warnings', [...arr(m.warnings), ...arr(res.warnings)]),
			...restore(m.restore)
		];
	},

	pve(m) {
		const { host = {}, packages = {} } = m;
		return [
			...facts('Proxmox VE host', [
				['Host', str(host.hostname)], ['Node', str(host.node)], ['pve-manager', str(host.pve_version)], ['Kernel', str(host.kernel)],
				['OS', str(host.os)], ['Packages', `${packages.installed ?? 0} installed, ${packages.manual ?? 0} manual`]
			]),
			...table('Guests (configuration only)', ['VMID', 'Type', 'Name', 'Config'], arr(m.guests).map((g) => [str(g.vmid), str(g.type), str(g.name), code(g.config_file)])),
			...table('Storages', ['ID', 'Type', 'Path or pool', 'Content', 'Shared', 'Disabled'],
				arr(m.storages).map((s) => [str(s.id), str(s.type), str(s.path || s.pool || s.export), join(s.content), yes(s.shared), yes(s.disabled)])),
			...table('Disks', ['Device', 'Model', 'Serial', 'Size', 'Partition table'],
				arr(m.disks).map((d) => [code(d.path), str(d.model), str(d.serial), bytes(d.size_bytes), d.partition_table ? 'Saved' : '–'])),
			...layout(m, 'pve.pxar'), ...collectors(m), ...list('Warnings', m.warnings), ...restore(m.restore)
		];
	},

	docker(m) {
		const h = m.host ?? {};
		return [
			...facts('Docker host', [
				['Host', str(m.generator?.hostname || h.hostname)], ['Docker', str(h.docker_version) + (h.api_version ? ` (API ${h.api_version})` : '')],
				['OS', str(h.os)], ['Kernel', str(h.kernel)], ['Storage driver', str(h.storage_driver)], ['Root directory', code(h.root_dir)],
				['Volume access', str(h.volume_access)], ['Swarm', (h.swarm || 'inactive') + (h.swarm_manager ? ' (manager)' : '')],
				['Containers', `${h.containers ?? 0} (${h.containers_running ?? 0} running)`]
			]),
			...table('Containers', ['Name', 'State', 'Image', 'Compose', 'Volumes', 'Consistency', 'Skipped'],
				arr(m.containers).map((c) => [str(c.name), str(c.state), str(c.image), str(c.compose_project && `${c.compose_project} / ${c.compose_service ?? ''}`),
					join(arr(c.mounts).filter((x) => x.type === 'volume').map((x) => x.volume)), c.paused_for_backup ? 'Paused' : '–', str(c.skipped)])),
			...table('Volumes', ['Name', 'Driver', 'Used by', 'Archive entry', 'Access', 'Paused', 'Skipped'],
				arr(m.volumes).map((v) => [str(v.name), str(v.driver), join(v.used_by), code(v.entry), str(v.access), join(v.paused_containers), str(v.skipped)])),
			...table('Networks (user-defined)', ['Name', 'Driver', 'Subnets', 'Internal', 'Containers'],
				arr(m.networks).filter((n) => !n.builtin).map((n) => [str(n.name), str(n.driver), join(arr(n.subnets).map((s) => s.subnet).filter(Boolean)), yes(n.internal), join(n.containers)])),
			...table('Compose projects', ['Project', 'Working directory', 'Services', 'Archived files'],
				arr(m.compose_projects).map((p) => [str(p.name), code(p.working_dir), join(p.services), arr(p.archived).length ? join(p.archived.map((f: Json) => f.source)) : { bad: 'None' }])),
			...table('Images', ['Image', 'Digest', 'Size', 'In backup', 'Used by'],
				arr(m.images).map((i) => [str(i.repo_tags?.[0] ?? i.id?.replace('sha256:', '').slice(0, 12)), str(i.repo_digests?.[0]?.split('@')[1]?.slice(0, 19)), bytes(i.size_bytes ?? 0),
					i.saved ? 'Saved' : i.local ? 'Local, not saved' : 'Reference', join(i.used_by)])),
			...layout(m, 'docker.pxar'),
			...table('Host paths', ['Path', 'Archive entry', 'Access', 'Skipped'], arr(m.host_paths).map((p) => [code(p.path), code(p.entry), str(p.access), str(p.skipped)])),
			...table('Bind mounts (archived only when listed as a host path)', ['Host path', 'Containers'], arr(m.bind_mounts).map((b) => [code(b.source), join(b.containers)])),
			...collectors(m), ...list('Warnings', m.warnings), ...restore(m.restore)
		];
	},

	m365(m) {
		const units = arr(m.units);
		const archives = units.flatMap((u) => arr(u.archives));
		const sum = (key: string) => archives.reduce((n, a) => n + (a[key] ?? 0), 0);
		const count = (s: string) => units.filter((u) => u.status === s).length;
		return [
			...facts('Microsoft 365 tenant', [
				['Tenant', str(m.tenant?.display_name)], ['Tenant ID', code(m.tenant?.id)], ['Agent', str(m.generator?.hostname)],
				['Units', `${units.length} (${count('completed')} completed, ${count('failed')} failed, ${count('skipped')} skipped)`],
				['Items', String(sum('items'))], ['Fetched from Graph', bytes(sum('downloaded'))], ['Directory group', code(m.job?.group)]
			]),
			...table('Units', ['Kind', 'Name', 'Group', 'Status', 'Items', 'Snapshot', 'Notes'],
				units.map((u) => [str(u.kind), str(u.name), code(u.group), status(u.status), join(arr(u.archives).map((a) => `${a.name}: ${a.items ?? 0}`)),
					code(u.snapshot_time && new Date(u.snapshot_time * 1000).toISOString().replace('.000Z', 'Z')), notes(u.error, ...arr(u.warnings))])),
			...list('Warnings', m.warnings),
			...(m.restore ? facts('Restore', Object.entries(m.restore).sort().map(([k, v]) => [k, str(v)])) : [])
		];
	},

	vcs(m) {
		const { source: src = {}, generator: gen = {}, totals: t = {} } = m;
		const r = m.restore;
		const commands = [r?.restore, r?.push].filter(Boolean).join('\n');
		return [
			...facts('Git repositories', [
				['Source', ({ gitlab: 'GitLab', github: 'GitHub' } as Record<string, string>)[src.provider] ?? 'Git'], ['URL', code(src.base_url)], ['Version', src.version ?? ''],
				['Token of', src.username ? src.username + (src.is_admin ? ' (administrator)' : '') : ''],
				['Repositories', `${t.repositories ?? 0} (${t.completed ?? 0} completed, ${t.stale ?? 0} stale, ${t.failed ?? 0} failed, ${t.skipped ?? 0} skipped)`],
				['Mirrors', bytes(t.bytes)], ['Git on the agent', [gen.git_version, gen.lfs_version?.split(' ')[0] ?? 'no git-lfs'].filter(Boolean).join(', ')], ['Group', code(m.job?.group)]
			]),
			...table('Repositories', ['Path', 'Status', 'Fetch', 'Refs', 'Size', 'Includes', 'Notes'],
				arr(m.repositories).map((x) => [
					code(x.path), status(x.status), x.changed ? 'Changed' : 'Unchanged', String(x.refs ?? 0), bytes(x.bytes) + (x.lfs_bytes ? ` + ${bytes(x.lfs_bytes)} LFS` : ''),
					join([x.kind === 'gist' && 'gist', x.wiki && 'wiki', x.archived && 'archived', x.fork && 'fork',
						(x.issues || x.pulls || x.comments || x.releases) && `${x.issues ?? 0} issues, ${x.pulls ?? 0} PRs, ${x.comments ?? 0} comments, ${x.releases ?? 0} releases`].filter(Boolean)),
					notes(x.error, x.status === 'stale' && x.last_fetched && `last fetched ${dateTime(x.last_fetched)}`, ...arr(x.warnings))
				])),
			...list('Warnings', m.warnings),
			...(commands || r?.readme ? [{ title: 'Restore', note: r.readme && `Full instructions: ${r.readme}.`, code: commands || undefined }] : [])
		];
	},

	remote(m) {
		const { remote: r = {}, totals: t = {}, spec = {} } = m;
		const split = spec.split === 'per_root';
		return [
			...facts('Remote storage', [
				['Remote', [r.name, r.backend].filter(Boolean).join(' · ')], ['Endpoint', code(r.identity)],
				['Credential', r.profile ? `Agent credential profile ${r.profile}` : "The remote's"],
				['Roots', `${t.roots ?? 0}${t.failed ? ` (${t.failed} failed)` : ''}${m.discovered ? ', found at the start of the run' : ''}`],
				['Objects', `${t.objects ?? 0} (${bytes(t.bytes ?? 0)})`], ['Snapshots', split ? 'One per root' : 'One, a directory per root'], ['Group', code(m.job?.group)]
			]),
			...chips('Include', spec.include), ...chips('Exclude', spec.exclude),
			...table('Roots', ['Root', 'Status', 'Objects', 'Size', ...(split ? ['Snapshot'] : []), 'Notes'],
				arr(m.roots).map((x) => [code(x.root || '/'), status(x.status), String(x.objects ?? 0), bytes(x.bytes), ...(split ? [code(x.snapshot_id || x.group)] : []), notes(x.error, x.note)])),
			...list('Warnings', m.warnings)
		];
	}
};

function filesystem(d: Json): Block[] {
	const r = d.reuse;
	return [
		...chips('Paths', d.paths), ...chips('Exclude patterns', d.exclude_paths),
		...table(`Archives (format ${d.format ?? '–'})`, ['Archive', 'Kind', 'Size', 'Chunks', 'New', 'Reused', 'Dedup'],
			arr(d.archives).map((a) => [code(a.name), str(a.kind), bytes(a.size_bytes), String(a.chunks ?? 0), String(a.new_chunks ?? 0), String(a.reused_chunks ?? 0), a.dedup ? a.dedup.toFixed(1) + '×' : '–'])),
		...(r ? facts('Change detection', [
			['Files', str(r.files)], ['Unchanged, not read again', str(r.reused_files)], ['Reused content', bytes(r.reused_bytes)],
			['Referenced previous chunks', bytes(r.injected_bytes)], ['Runs read again (padding)', String(r.rejected_runs ?? 0)]
		]) : []),
		...table(`Warnings${d.warnings_omitted ? ` (${d.warnings_omitted} more not listed)` : ''}`, ['Path', 'Message'], arr(d.warnings).map((w) => [code(w.path), str(w.message)]))
	];
}

export function runBlocks(details: Json): Block[] {
	if (!details) return [];
	const render = types[details.type];
	if (!render) return filesystem(details);
	return details.manifest ? render(details.manifest) : [];
}

/** Whether the details list each unit themselves, so the last progress adds nothing */
export const listsUnits = (d: Json) =>
	!!d?.archives || ['volumes', 'databases', 'units', 'repositories', 'roots'].some((k) => arr(d?.manifest?.[k]).length);
