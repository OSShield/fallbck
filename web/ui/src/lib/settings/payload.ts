// Pure helpers for the Settings pages. No imports, so `node --test` runs them as they are.

export const blankTarget = {
	id: '',
	name: '',
	target_type: 'pbs',
	endpoint: '',
	datastore: '',
	namespace: '',
	fingerprint: '',
	tls_verify: true,
	pxar_format: 'v1',
	encryption_mode: 'none',
	key_ring_id: '',
	has_token: false,
	labels: {} as Record<string, string>,
	/** Write-only: blank keeps the stored one */
	auth_token: ''
};
export type TargetState = typeof blankTarget;

export function fromTarget(record: object): TargetState {
	const s: any = structuredClone(blankTarget);
	for (const [k, v] of Object.entries(record)) if (k in s && v != null) s[k] = v;
	return s;
}

/** The recovery key isn't sent: it belongs to the key ring, and leaving it out keeps it */
export function targetPayload({ id: _, has_token: __, key_ring_id, ...s }: TargetState) {
	return { ...s, auth_token: s.auth_token.trim(), ...(s.encryption_mode === 'encrypt' && key_ring_id && { key_ring_id }) };
}

/** The PBS ACL path a datastore's token needs Datastore.Backup on */
export function aclPath(t: { datastore: string; namespace: string }): string {
	const ns = t.namespace.replace(/^\/+|\/+$/g, '');
	return `/datastore/${t.datastore}${ns && '/' + ns}`;
}

export interface TokenCheck {
	status: string;
	error?: string;
	token_id?: string;
	checked_at?: string;
	findings?: { path: string; problem: string }[];
	usage?: { total: number; used: number };
}

/** What PBS said about a datastore's API token: a label, its look and what it means */
export function tokenState(c: TokenCheck | null | undefined): [label: string, look: '' | 'good' | 'warn' | 'bad', about: string] {
	switch (c?.status) {
		case undefined:
			return ['Not checked yet', '', ''];
		case 'ok':
			return ['Connected', 'good', ''];
		case 'excess':
			return ['Token has too many privileges', 'warn', 'It can do more than Datastore.Backup, so a compromised server could delete backups.'];
		case 'missing':
			return ["Token can't write backups", 'bad', 'It lacks Datastore.Backup on this datastore, so backups fail.'];
		default:
			return ["Couldn't check the token", 'warn', c!.error ?? ''];
	}
}

export interface Requirement { key: string; op: string; values?: string[] }

/** A parsed selector in words */
export const describe = (rs: Requirement[]) =>
	rs.map(({ key, op, values: v = [] }) =>
		op === 'in' ? (v.length === 1 ? `${key} is ${v[0]}` : `${key} is one of ${v.join(', ')}`)
		: op === 'notin' ? `${key} is not ${v.join(' or ')} (or missing)`
		: op === 'exists' ? `has ${key}` : `has no ${key}`
	).join(' and ') || 'Matches everything.';

/** The first bytes of a key fingerprint, enough to tell keys apart */
export const shortKey = (fingerprint: string | undefined) => (fingerprint ?? '').slice(0, 23);
