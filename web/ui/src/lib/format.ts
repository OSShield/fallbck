// Text formatting and the list filter syntax. No imports, so `node --test` runs it as is.

/** Times show in the server's timezone, the one schedules run in */
export const zone: { timeZone?: string } = {};

const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];

/** Sizes in powers of 1024, like PBS shows them */
export function bytes(n: number | null | undefined): string {
	if (n == null || !isFinite(n)) return '–';
	let i = 0;
	while (n >= 1024 && i < units.length - 1) {
		n /= 1024;
		i++;
	}
	return `${i === 0 || n >= 100 ? Math.round(n) : Number(n.toFixed(1))} ${units[i]}`;
}

export function duration(ms: number): string {
	const s = Math.max(0, Math.round(ms / 1000));
	if (s < 60) return `${s}s`;
	if (s < 3600) return `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, '0')}s`;
	if (s < 86400) return `${Math.floor(s / 3600)}h ${String(Math.floor((s % 3600) / 60)).padStart(2, '0')}m`;
	return `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`;
}

/** "5m ago", "in 3h"; a date once it's over a week away */
export function ago(at: string | null | undefined, now: number): string {
	if (!at) return 'never';
	let ms = now - Date.parse(at);
	if (ms < 0 && ms > -5000) ms = 0; // clocks are never quite the same
	const s = Math.round(Math.abs(ms) / 1000);
	if (s > 7 * 86400) return new Date(at).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric', ...zone });
	const n = s < 60 ? `${s}s` : s < 3600 ? `${Math.floor(s / 60)}m` : s < 86400 ? `${Math.floor(s / 3600)}h` : `${Math.floor(s / 86400)}d`;
	return ms < 0 ? `in ${n}` : `${n} ago`;
}

export const dateTime = (at: string | null | undefined) =>
	at ? new Date(at).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short', ...zone }) : '–';

export const clockTime = (at: string) => new Date(at).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', hourCycle: 'h23', ...zone });

const days = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];

/** The common schedules in words; anything else stays the cron expression */
export function schedule(cron: string): string {
	const c = cron.trim();
	if (!c) return 'Manual';
	const named: Record<string, string> = { '@hourly': 'Hourly', '@daily': 'Daily at 00:00', '@midnight': 'Daily at 00:00', '@weekly': 'Weekly, Sun 00:00' };
	if (named[c]) return named[c];
	if (c.startsWith('@every ')) return 'Every ' + c.slice(7);
	const [min, hour, dom, month, dow, extra] = c.split(/\s+/);
	if (extra !== undefined || dow === undefined || month !== '*') return c;
	const num = /^\d+$/;
	if (dom === '*' && dow === '*') {
		const every = /^\*\/(\d+)$/;
		if (hour === '*' && every.test(min)) return `Every ${min.slice(2)} minutes`;
		if (hour === '*' && num.test(min)) return min === '0' ? 'Hourly' : `Hourly at :${min.padStart(2, '0')}`;
		if (every.test(hour) && num.test(min)) return `Every ${hour.slice(2)} hours`;
	}
	if (!num.test(min) || !num.test(hour)) return c;
	const time = `${hour.padStart(2, '0')}:${min.padStart(2, '0')}`;
	if (dom === '*' && dow === '*') return `Daily at ${time}`;
	if (dom === '*' && /^[0-7]$/.test(dow)) return `Weekly, ${days[Number(dow)]} ${time}`;
	if (dom === '*' && dow === '1-5') return `Weekdays at ${time}`;
	if (dow === '*' && num.test(dom)) return `Monthly, day ${dom} ${time}`;
	return c;
}

/** "db-01 type:database label:"a b"" as qualifiers; plain words have an empty key */
export function parseQuery(q: string): [key: string, value: string][] {
	return [...q.matchAll(/(?:(\w+):)?(?:"([^"]*)"|(\S+))/g)]
		.map((m): [string, string] => [m[1]?.toLowerCase() ?? '', m[2] ?? m[3]])
		.filter(([, v]) => v !== '');
}

export const qualifier = (q: string, key: string) => parseQuery(q).find(([k]) => k === key)?.[1] ?? '';

/** q with key set to value, or without key when value is empty */
export function withQualifier(q: string, key: string, value: string): string {
	const rest = parseQuery(q).filter(([k]) => k !== key);
	if (value) rest.push([key, value]);
	return rest.map(([k, v]) => (k ? k + ':' : '') + (/\s/.test(v) ? `"${v}"` : v)).join(' ');
}

export type Labels = Record<string, string> | null | undefined;

export const labelText = ([k, v]: [string, string]) => (v ? `${k}=${v}` : k);

/** label:key, label:value and label:key=value all match */
export const hasLabel = (labels: Labels, want: string) =>
	Object.entries(labels ?? {}).some((l) => l[0] === want || l[1] === want || labelText(l) === want);

/** "a=b c" (or comma separated) as labels */
export const parseLabels = (text: string): Record<string, string> =>
	Object.fromEntries(
		text.split(/[\s,]+/).filter(Boolean).map((l) => {
			const i = l.indexOf('=');
			return i < 0 ? [l, ''] : [l.slice(0, i), l.slice(i + 1)];
		})
	);
