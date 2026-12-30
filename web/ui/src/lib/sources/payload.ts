// The source forms' state is the API's record plus the write-only credential fields.
// blank() is a new one, fromRecord() an existing one, and toPayload() keeps only what the
// chosen sign-in method or backend uses. No imports, so `node --test` runs it as is.

export type KindName = 'tenants' | 'git' | 'remotes';

const common = { id: '', name: '', labels: {} as Record<string, string>, jobs: 0 };

export function blank() {
	return {
		tenants: {
			...common,
			tenant_id: '',
			client_id: '',
			auth_method: 'secret',
			/** The day only, as <input type="date"> has it */
			secret_expires: '',
			has_secret: false,
			has_certificate: false,
			secret: '',
			certificate_pem: '',
			key_pem: ''
		},
		git: {
			...common,
			provider: 'gitlab',
			base_url: '',
			auth_type: 'token',
			token_expires: '',
			ca_pem: '',
			app_id: null as number | null,
			installation_id: null as number | null,
			has_token: false,
			token: '',
			clear_token: false,
			app_key: ''
		},
		remotes: {
			...common,
			backend: 's3',
			auth_method: 'stored',
			provider: '',
			region: '',
			endpoint: '',
			path_style: false,
			account: '',
			host: '',
			port: null as number | null,
			user: '',
			domain: '',
			known_hosts: [] as string[],
			tls: 'explicit',
			url: '',
			vendor: 'other',
			has_secret: false,
			secrets: { access_key_id: '', secret_access_key: '', account_key: '', sas_url: '', password: '', key_pem: '', bearer_token: '' }
		}
	};
}

export type States = ReturnType<typeof blank>;
export type Tenant = States['tenants'];
export type Git = States['git'];
export type Remote = States['remotes'];

export function fromRecord<K extends KindName>(kind: K, record: object): States[K] {
	const s: any = blank()[kind];
	for (const [k, v] of Object.entries(record)) if (k in s && v != null) s[k] = v;
	for (const k of ['secret_expires', 'token_expires']) if (s[k]) s[k] = s[k].slice(0, 10);
	return s;
}

const day = (d: string) => (d ? `${d}T00:00:00Z` : undefined);
const pick = <T extends object>(o: T, keys: string[]) => Object.fromEntries(Object.entries(o).filter(([k, v]) => keys.includes(k) && v !== '' && v != null));

/** Per backend: its settings and its credentials */
const remoteFields: Record<string, [settings: string[], secrets: string[]]> = {
	s3: [['provider', 'region', 'endpoint', 'path_style'], ['access_key_id', 'secret_access_key']],
	azureblob: [['account', 'endpoint'], ['account_key', 'sas_url']],
	azurefiles: [['account', 'endpoint'], ['account_key', 'sas_url']],
	sftp: [['host', 'port', 'user', 'known_hosts'], ['password', 'key_pem']],
	smb: [['host', 'port', 'user', 'domain'], ['password']],
	ftp: [['host', 'port', 'user', 'tls'], ['password']],
	webdav: [['url', 'vendor', 'user'], ['password', 'bearer_token']]
};

/** Without a credential in it, the server keeps the stored one */
export function toPayload(kind: KindName, state: States[KindName]): Record<string, unknown> {
	const base = { name: state.name, labels: state.labels };
	if (kind === 'tenants') {
		const s = state as Tenant;
		return {
			...base,
			...pick(s, ['tenant_id', 'client_id', 'auth_method']),
			...(s.auth_method === 'secret' && { secret: s.secret, secret_expires: day(s.secret_expires) }),
			...(s.auth_method === 'certificate' && { certificate_pem: s.certificate_pem.trim(), key_pem: s.key_pem.trim() })
		};
	}
	if (kind === 'git') {
		const s = state as Git;
		const all = { ...base, provider: s.provider, base_url: s.base_url, ca_pem: s.ca_pem };
		if (isApp(s)) return { ...all, auth_type: 'github_app', app_id: s.app_id ?? 0, installation_id: s.installation_id ?? 0, app_key: s.app_key.trim() };
		return {
			...all,
			auth_type: 'token',
			token: s.clear_token ? '' : s.token,
			clear_token: s.clear_token,
			token_expires: s.clear_token ? undefined : day(s.token_expires)
		};
	}
	const s = state as Remote;
	const [settings, credentials] = remoteFields[s.backend];
	const secrets = pick(s.secrets, credentials);
	return {
		...base,
		...pick(s, ['backend', 'auth_method', ...settings]),
		...(s.auth_method !== 'agent' && Object.keys(secrets).length && { secrets })
	};
}

/** Whether a git connection signs in as a GitHub App; only GitHub has them */
export const isApp = (s: { provider: string; auth_type: string }) => s.provider === 'github' && s.auth_type === 'github_app';

/** Where a remote is, for the list */
export function remoteEndpoint(r: Partial<Remote>): string {
	if (r.backend === 's3') return r.endpoint || ['AWS', r.region].filter(Boolean).join(' ');
	if (r.account) return r.endpoint ? `${r.endpoint} (${r.account})` : r.account;
	return r.url || (r.host ?? '') + (r.port ? `:${r.port}` : '');
}

/**
 * Hetzner Storage Box: SFTP on port 23 at <main account>.your-storagebox.de. A sub-account
 * logs in on its main account's host. undefined when user isn't a Storage Box user.
 */
export function hetzner(user: string): { host: string; port: number } | undefined {
	const main = user.trim().replace(/-sub\d+$/, '');
	return /^u\d+$/.test(main) ? { host: `${main}.your-storagebox.de`, port: 23 } : undefined;
}

const quote = (s: string) => (/^[A-Za-z0-9_.:/@=+-]+$/.test(s) ? s : `'${s.replaceAll("'", `'\\''`)}'`);

/** The agent command that checks a remote: the server never connects to one itself */
export function remoteTestCommand(r: Remote): string {
	const onAgent = r.auth_method === 'agent';
	const name = onAgent ? '<profile>' : 'test';
	let endpoint: string;
	let root = '<path>';
	let credential = '--ask-secret';
	const flags: string[] = [];
	const flag = (n: string, v: string) => v && flags.push(`--${n} ${quote(v)}`);
	if (r.backend === 's3') {
		[endpoint, root] = [r.endpoint || 'aws', '<bucket>'];
		credential = '--access-key-id <access key id> --ask-secret';
		flag('region', r.region);
	} else if (r.backend === 'azureblob' || r.backend === 'azurefiles') {
		[endpoint, root] = [r.endpoint || r.account, r.backend === 'azurefiles' ? '<share>' : '<container>'];
		if (r.endpoint) flag('user', r.account);
	} else if (r.backend === 'webdav') {
		endpoint = r.url;
		flag('user', r.user);
	} else {
		// Implicit TLS without a port is on 990, which the profile has to name
		const port = r.port || (r.backend === 'ftp' && r.tls === 'implicit' ? 990 : 0);
		endpoint = r.host + (port ? `:${port}` : '');
		if (r.backend === 'smb') root = '<share>';
		if (r.backend === 'ftp' && r.tls !== 'explicit') flag('tls', r.tls);
		flag('user', r.user);
		if (r.backend === 'smb') flag('domain', r.domain);
		if (r.backend === 'sftp') flag('host-key', r.known_hosts[0] ?? '');
	}
	const test = [`fallbck-agent remote profile test --name ${name} --root ${root}`, ...flags].join(' ');
	return onAgent ? test : `fallbck-agent remote profile create --name ${name} --backend ${r.backend} --endpoint ${quote(endpoint)} ${credential}\n${test}`;
}
