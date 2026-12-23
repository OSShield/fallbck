import type { Labels } from './format.ts';

export class ApiError extends Error {
	status: number;
	/** Shown next to errors, so they can be found in the server log */
	requestId: string;
	constructor(message: string, status = 0, requestId = '') {
		super(message);
		this.status = status;
		this.requestId = requestId;
	}
}

/** The server's clock minus this browser's, so a wrong local clock doesn't turn agents offline */
export const server = { skew: 0 };

export async function api<T>(path: string, init: { method?: string; body?: unknown } = {}): Promise<T> {
	let resp: Response;
	try {
		resp = await fetch('/api/v1' + path, {
			method: init.method,
			headers: { 'X-Requested-With': 'fallbck', ...(init.body !== undefined && { 'Content-Type': 'application/json' }) },
			body: init.body === undefined ? undefined : JSON.stringify(init.body)
		});
	} catch {
		throw new ApiError("Can't reach the server");
	}
	if (resp.status === 401) {
		location.href = '/auth/login?next=' + encodeURIComponent(location.pathname + location.search);
		return new Promise(() => {}); // the page is going away
	}
	const date = Date.parse(resp.headers.get('Date') ?? '');
	if (date) server.skew = date - Date.now();
	const data = await resp.json().catch(() => null);
	if (!resp.ok) throw new ApiError(data?.error ?? `The server answered ${resp.status}`, resp.status, resp.headers.get('X-Request-Id') ?? '');
	return data;
}

export interface Me {
	email?: string;
	name?: string;
	subject: string;
	permissions: string[];
	server: { version: string; timezone: string; temporal_ui: boolean; agent_updates: boolean };
}

/** Set once by the root layout. can() hides what nobody in this role can do; the server checks every request. */
export const session = { me: undefined as unknown as Me };
export const can = (...perms: string[]) => perms.some((p) => session.me.permissions.includes(p));

export interface Agent {
	id: string;
	hostname: string;
	ip_address: string;
	os: string;
	arch: string;
	version: string;
	agent_type: string;
	behind: boolean;
	debug_logging: boolean;
	auto_update: boolean;
	self_update: boolean;
	update_requested_at?: string;
	update_error?: string;
	/** The job types it can run */
	job_types: string[];
	db_engines: string[] | null;
	git_version: string;
	remote_backends: string[] | null;
	inventory?: Inventory;
	inventory_detail?: Inventory & {
		hostname: string;
		config_path?: string;
		data_dir?: string;
		settings?: Record<string, string>;
		docker?: { version?: string; containers: { name: string; image: string; state: string; project?: string }[] | null; volumes: { name: string; driver?: string }[] | null };
		kubernetes?: { server_version?: string; namespaces: { name: string; pvcs: number }[] | null };
		pve?: { version?: string; node?: string };
	};
	inventory_detail_at?: string;
	status: string;
	labels: Labels;
	last_seen_at: string | null;
	created_at: string;
}

interface Disk { path: string; free_bytes: number }
interface Profile { name: string; engine?: string }
export interface Inventory {
	uptime_seconds?: number;
	profiles?: Profile[];
	vcs_profiles?: Profile[];
	m365_profiles?: Profile[];
	remote_profiles?: Profile[];
	tools?: Record<string, { name: string; path?: string; version?: string }[]>;
	spool?: Disk;
	data?: Disk;
	vcs_state?: Disk;
}

export interface Alert { level: 'danger' | 'warning' | 'info'; title: string; detail?: string; job_id?: string }

export interface Job {
	id: string;
	name: string;
	agent_id: string;
	target_id: string;
	agent_name?: string;
	target_name?: string;
	schedule_cron: string;
	enabled: boolean;
	direct_pbs: boolean;
	job_type: string;
	source?: string;
	labels: Labels;
	last_run?: { run_id: string; status: string; at: string };
	next_run_at?: string;
}

export interface Run {
	id: string;
	number: number;
	job_id: string;
	agent_id: string;
	target_id: string;
	status: string;
	start_time: string | null;
	end_time: string | null;
	created_at: string;
	bytes_scanned: number;
	bytes_uploaded: number;
	dedup_ratio: number;
	chunk_count: number;
	error_message: string;
	pbs_snapshot_id: string;
	log_tail?: string;
	key_fingerprint?: string;
	details?: Record<string, any>;
	progress?: {
		phase?: string;
		items?: Record<string, { name?: string; status: string; mode?: string; bytes_uploaded?: number; note?: string; error?: string }>;
		steps?: { name: string; started_at: string }[];
	};
	trigger?: string;
	triggered_by?: string;
	job_name: string;
	job_type: string;
	agent_name: string;
	target_name: string;
	target_namespace?: string;
}

export interface RunStats {
	by_status: Record<string, number>;
	last_24h: Record<string, number>;
	days: { date: string; succeeded: number; failed: number }[];
}

export interface Target {
	id: string;
	name: string;
	endpoint: string;
	datastore: string;
	namespace: string;
	pxar_format: string;
	encryption_mode: string;
	key_ring_name?: string;
	token_check: null | { status: string; error?: string; findings?: { path: string; problem: string }[]; usage?: { total: number; used: number } };
}

export const jobTypes: Record<string, string> = {
	filesystem: 'Files', database: 'Database', kubernetes: 'Kubernetes', pve: 'Proxmox VE', docker: 'Docker host',
	m365: 'Microsoft 365', vcs: 'Git', remote: 'Remote storage'
};

/** Without a heartbeat for this long an agent is offline (agenthealth.StaleAfter) */
const staleAfter = 90_000;
export const online = (a: Agent, now: number) =>
	a.status !== 'offline' && a.last_seen_at != null && now - Date.parse(a.last_seen_at) <= staleAfter;

const engines: Record<string, string> = { postgres: 'PostgreSQL', mysql: 'MySQL', mongodb: 'MongoDB', mssql: 'SQL Server' };

/** What an agent can back up, as [job type, label]; databases by engine when the agent reports them */
export const capabilities = (a: Agent): [type: string, label: string][] =>
	a.job_types.flatMap((t): [string, string][] =>
		t === 'database' && a.db_engines?.length ? a.db_engines.map((e) => [t, engines[e] ?? e]) : [[t, jobTypes[t] ?? t]]
	);

export const runJob = (id: string) => api<{ id: string }>(`/jobs/${id}/run`, { method: 'POST' });

/** The API replaces a job as a whole, so send back what it has now */
export async function setJobEnabled(id: string, enabled: boolean) {
	const job = await api<Job>(`/jobs/${id}`);
	await api(`/jobs/${id}`, { method: 'PUT', body: { ...job, enabled } });
}
