// The job form's state is the API's job record with every type's config filled in, so the
// form binds straight to it. fromJob() fills the gaps with the old UI's defaults; toPayload()
// keeps only what the chosen type sends. Fields the form doesn't know pass through as they are.

/** Every config the form can edit, at the defaults a new job starts with */
export function blank() {
	return {
		id: '',
		name: '',
		agent_id: '',
		target_id: '',
		job_type: 'filesystem',
		schedule_cron: '0 2 * * *',
		enabled: true,
		direct_pbs: false,
		backup_id: '',
		labels: {} as Record<string, string>,
		backup_paths: [] as string[],
		exclude_paths: [] as string[],
		one_file_system: false,
		db_config: {
			engine: 'postgres',
			host: '',
			port: 0,
			user: '',
			/** Write-only: blank keeps the stored one */
			password: '',
			clear_password: false,
			has_password: false,
			profile: '',
			tls: { mode: '', ca_file: '' },
			databases: [] as string[],
			exclude_databases: [] as string[],
			compression: 'none',
			backup_id: '',
			postgres: { mode: 'dump', format: 'custom', role_passwords: 'auto', globals: true, extra_dump_args: [] as string[] },
			mysql: { single_transaction: true, include_binlogs: false, per_database: false, extra_dump_args: [] as string[] },
			mongodb: { oplog: true, read_preference: '', auth_source: '', auth_mechanism: '', replica_set: '', extra_args: [] as string[] },
			mssql: { mode: 'auto', full_every_days: 7, include_log: false, compression: false, copy_only: false, backup_dir: '', agent_dir: '' },
			kubernetes: { namespace: '', service: '', secret_name: '', password_key: '', user_key: '', tools_image: '' }
		},
		k8s_config: {
			namespaces: { include: [] as string[], exclude: [] as string[] },
			label_selector: '',
			resources: { exclude_extra: [] as string[], include_secrets: true },
			volumes: {
				mode: 'all',
				label_selector: '',
				skip_label_selector: '',
				/** null on the wire when both are empty: volumes then follow the resources filter */
				namespaces: { include: [] as string[], exclude: [] as string[] },
				storage_classes: [] as string[],
				exclude_storage_classes: [] as string[],
				snapshot_class_overrides: {} as Record<string, string>,
				allow_live_fallback: true,
				continue_on_error: true,
				parallelism: 2,
				snapshot_timeout: '',
				volume_timeout: ''
			}
		},
		pve_config: { data_paths: [] as string[], exclude_paths: [] as string[], include_root_home: true, include_guest_images: false },
		docker_config: {
			exclude_containers: [] as string[],
			exclude_volumes: [] as string[],
			pause_containers: [] as string[],
			exclude_paths: [] as string[],
			host_paths: [] as string[],
			images: 'refs',
			include_unused_volumes: true,
			include_stopped: true
		},
		m365_config: {
			tenant_id: '',
			workloads: { mailboxes: true, onedrive: true, sites: true, teams: true, entra: true },
			users: { groups: [] as string[], include: [] as string[], exclude: [] as string[], shared: true, unlicensed: false },
			sites: { include: [] as string[], exclude: [] as string[] },
			teams: { include: [] as string[], exclude: [] as string[] },
			mail_folder_excludes: ['Deleted Items', 'Junk Email', 'Conversation History'],
			exclude_types: [] as string[],
			exclude_paths: [] as string[],
			concurrency: 0,
			backup_id: '',
			profile: ''
		},
		vcs_config: {
			connection_id: '',
			groups: [] as string[],
			exclude: [] as string[],
			repositories: [] as string[],
			include_subgroups: true,
			archived: true,
			forks: true,
			starred: false,
			gists: { own: false, starred: false, users: [] as string[], ids: [] as string[] },
			workloads: { lfs: true, wiki: true, metadata: false },
			max_repo_size: 0,
			concurrency: 0,
			profile: '',
			backup_id: ''
		},
		remote_config: { remote_id: '', roots: [] as string[], include: [] as string[], exclude: [] as string[], split: 'single', backup_id: '', profile: '' }
	};
}

export type JobState = ReturnType<typeof blank>;

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** over on top of base; null and missing keep the base value */
function merge<T>(base: T, over: unknown): T {
	if (over === null || over === undefined) return base;
	if (!isObj(base) || !isObj(over)) return over as T;
	const out: Record<string, unknown> = { ...base };
	for (const [k, v] of Object.entries(over)) out[k] = k in base ? merge(base[k], v) : v;
	return out as T;
}

/** A stored job as form state */
export function fromJob(job: object): JobState {
	const s = merge(blank(), structuredClone(job));
	// 0 means unset here; the server uses these defaults then
	s.db_config.mssql.full_every_days ||= 7;
	s.k8s_config.volumes.parallelism ||= 2;
	return s;
}

const num = (v: unknown) => Number(v) || 0;
const configs = ['db_config', 'k8s_config', 'pve_config', 'docker_config', 'm365_config', 'vcs_config', 'remote_config'] as const;
const typeConfig: Record<string, (typeof configs)[number]> = {
	database: 'db_config', kubernetes: 'k8s_config', pve: 'pve_config', docker: 'docker_config', m365: 'm365_config', vcs: 'vcs_config', remote: 'remote_config'
};

/**
 * The request body for POST/PUT /jobs. agentType and vcsProvider come from the chosen
 * agent and Git connection: a database job on a cluster agent dumps from a pod, and a Git
 * job sends only the fields of its provider.
 */
export function toPayload(form: JobState, ctx: { agentType?: string; vcsProvider?: string } = {}) {
	const s = structuredClone(form);
	const t = s.job_type;
	const files = t === 'filesystem';
	const p: Record<string, unknown> = {
		name: s.name.trim(),
		agent_id: s.agent_id,
		target_id: s.target_id,
		job_type: t,
		schedule_cron: s.schedule_cron.trim(),
		enabled: s.enabled,
		direct_pbs: s.direct_pbs,
		backup_id: s.backup_id.trim(),
		labels: s.labels,
		backup_paths: files ? s.backup_paths : [],
		exclude_paths: files ? s.exclude_paths : [],
		one_file_system: files && s.one_file_system
	};
	const key = typeConfig[t];
	if (!key) return p;

	if (t === 'database') {
		const { password, clear_password, has_password, postgres, mysql, mongodb, mssql, kubernetes, ...dc } = s.db_config;
		const out: Record<string, unknown> = { ...dc, port: num(dc.port), backup_id: dc.backup_id.trim(), host: dc.host.trim() };
		const engine = dc.engine as 'postgres' | 'mysql' | 'mongodb' | 'mssql';
		out[engine] = { postgres, mysql, mongodb, mssql }[engine];
		if (engine === 'mssql') {
			out.compression = 'none';
			out.mssql = { ...mssql, full_every_days: num(mssql.full_every_days) || 7 };
		}
		if (ctx.agentType === 'kubernetes') {
			out.profile = '';
			out.tls = { ...dc.tls, ca_file: '' };
			out.kubernetes = kubernetes;
		}
		if (password) out.password = password;
		if (clear_password) out.clear_password = true;
		p.db_config = out;
	} else if (t === 'kubernetes') {
		const v = s.k8s_config.volumes;
		const ns = v.namespaces;
		p.k8s_config = {
			...s.k8s_config,
			volumes: { ...v, parallelism: num(v.parallelism) || 2, namespaces: ns && (ns.include.length || ns.exclude.length) ? ns : null }
		};
	} else if (t === 'vcs') {
		const { groups, exclude, repositories, include_subgroups, archived, forks, starred, gists, max_repo_size, ...vc } = s.vcs_config;
		const provider = ctx.vcsProvider ?? '';
		const hosted = provider === 'gitlab' || provider === 'github';
		const github = provider === 'github';
		const out: Record<string, unknown> = {
			...vc,
			workloads: { ...vc.workloads, wiki: hosted && vc.workloads.wiki, metadata: github && vc.workloads.metadata },
			concurrency: num(vc.concurrency)
		};
		if (hosted) Object.assign(out, { groups, exclude, archived, forks, max_repo_size: Math.round(num(max_repo_size)) });
		if (provider === 'gitlab') out.include_subgroups = include_subgroups;
		if (!hosted || github) out.repositories = repositories;
		if (github) Object.assign(out, { starred, gists });
		p.vcs_config = out;
	} else if (t === 'm365') {
		p.m365_config = { ...s.m365_config, concurrency: num(s.m365_config.concurrency) };
	} else {
		p[key] = s[key];
	}
	return p;
}

/** Lines of a textarea as a list, blanks dropped */
export const lines = (text: string) => text.split('\n').map((l) => l.trim()).filter(Boolean);

/** "storageclass=snapshotclass" lines and back */
export const pairs = (m: Record<string, string>) => Object.entries(m).map(([k, v]) => `${k}=${v}`);
export function fromPairs(list: string[]): Record<string, string> {
	const out: Record<string, string> = {};
	for (const l of list) {
		const i = l.indexOf('=');
		if (i > 0) out[l.slice(0, i).trim()] = l.slice(i + 1).trim();
	}
	return out;
}

export type Schedule = 'manual' | 'hourly' | 'daily' | 'cron';

/** Which schedule button a cron expression belongs to, and the time for Daily */
export function scheduleKind(cron: string): [Schedule, string] {
	const c = cron.trim();
	if (!c) return ['manual', '02:00'];
	if (c === '0 * * * *' || c === '@hourly') return ['hourly', '02:00'];
	const m = /^(\d{1,2}) (\d{1,2}) \* \* \*$/.exec(c);
	if (m && +m[1] < 60 && +m[2] < 24) return ['daily', `${m[2].padStart(2, '0')}:${m[1].padStart(2, '0')}`];
	return ['cron', '02:00'];
}

export function dailyCron(time: string) {
	const [h, m] = time.split(':');
	return `${Number(m) || 0} ${Number(h) || 0} * * *`;
}
