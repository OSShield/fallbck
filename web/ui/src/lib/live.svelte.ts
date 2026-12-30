import { onMount } from 'svelte';
import { api, server, type Agent, type ApiError, type Job, type Target } from './api';

interface Event { kind: string; id?: string; op?: string }

// null means "anything may have changed"
const listeners = new Set<(e: Event | null) => void>();

/** now ticks every second, on the server's clock; downSince is when live updates were lost */
export const clock = $state({ now: Date.now(), downSince: 0 });

/** Runs for as long as the root layout is mounted. One stream for the whole page, closed while the tab is hidden. */
export function startLive() {
	let es: EventSource | undefined;
	let retry: ReturnType<typeof setTimeout>;
	let missed = false;
	const resync = () => listeners.forEach((f) => f(null));
	const close = () => {
		clearTimeout(retry);
		es?.close();
		es = undefined;
		missed = true;
	};
	const connect = () => {
		es = new EventSource('/api/v1/events');
		es.onopen = () => {
			clock.downSince = 0;
			if (missed) resync();
			missed = false;
		};
		es.onmessage = (m) => {
			const e: Event = JSON.parse(m.data);
			listeners.forEach((f) => f(e.kind === 'resync' ? null : e));
		};
		es.onerror = () => {
			missed = true;
			clock.downSince ||= clock.now;
			// The browser only reconnects by itself after a dropped connection, not after an
			// HTTP error. Refetching sends an expired session to the login page.
			if (es?.readyState === EventSource.CLOSED) {
				resync();
				retry = setTimeout(connect, 5000);
			}
		};
	};
	const visibility = () => {
		close();
		if (!document.hidden) connect();
	};
	onMount(() => {
		const tick = setInterval(() => (clock.now = Date.now() + server.skew), 1000);
		document.addEventListener('visibilitychange', visibility);
		if (!document.hidden) connect();
		return () => {
			clearInterval(tick);
			document.removeEventListener('visibilitychange', visibility);
			close();
		};
	});
}

/**
 * API data that refetches itself when one of kinds changes; with an id, only for events
 * about that object. List "progress" to follow a run's live progress too. A null path
 * fetches nothing.
 */
export class Live<T> {
	data = $state.raw<T>();
	error = $state.raw<ApiError>();
	#load = () => {};
	reload = () => this.#load();

	constructor(path: () => string | null, kinds: string[], id?: () => string) {
		$effect(() => {
			const p = path();
			const only = id?.();
			let stopped = false;
			let busy = false;
			let again = false;
			let last = 0;
			let timer: ReturnType<typeof setTimeout> | undefined;
			if (p === null) return;

			const load = async () => {
				again = busy;
				if (busy) return;
				busy = true;
				last = Date.now();
				try {
					const data = await api<T>(p);
					if (!stopped) [this.data, this.error] = [data, undefined];
				} catch (e) {
					if (!stopped) {
						this.error = e as ApiError;
						// What's on screen stays when a refresh fails, but not when it's gone or forbidden
						if (this.error.status >= 400 && this.error.status < 500) this.data = undefined;
					}
				}
				busy = false;
				if (again && !stopped) soon();
			};
			// At most one request a second, however many events come in
			const soon = () => {
				timer ??= setTimeout(() => {
					timer = undefined;
					load();
				}, Math.max(100, last + 1000 - Date.now()));
			};
			const on = (e: Event | null) => {
				if (!e) return soon();
				if (!kinds.includes(e.kind) || (only && e.id && e.id !== only)) return;
				if (e.op === 'progress' && !kinds.includes('progress')) return;
				// Heartbeats change one timestamp: no need to ask the server
				if (e.op === 'seen') return this.#seen(e.id);
				soon();
			};
			this.#load = load;
			load();
			listeners.add(on);
			return () => {
				stopped = true;
				clearTimeout(timer);
				listeners.delete(on);
			};
		});
	}

	#seen(id?: string) {
		const touch = (x: any) => (x?.id === id && 'last_seen_at' in x ? { ...x, last_seen_at: new Date(Date.now() + server.skew).toISOString() } : x);
		this.data = (Array.isArray(this.data) ? this.data.map(touch) : touch(this.data)) as T;
	}
}

/** One toast at a time; errors stay until dismissed */
export const toast = $state({ text: '', error: false, href: '', link: '' });
let toastTimer: ReturnType<typeof setTimeout>;
export function notify(text: string, o: { error?: boolean; href?: string; link?: string } = {}) {
	clearTimeout(toastTimer);
	Object.assign(toast, { text, error: !!o.error, href: o.href ?? '', link: o.link ?? '' });
	if (!o.error) toastTimer = setTimeout(() => (toast.text = ''), 6000);
}

/** Runs an action; a failure shows as a toast and gives undefined */
export async function act<T>(fn: () => Promise<T>): Promise<T | undefined> {
	try {
		return await fn();
	} catch (e) {
		notify((e as Error).message, { error: true });
	}
}

export async function copy(text: string) {
	try {
		await navigator.clipboard.writeText(text);
		notify('Copied');
	} catch {
		notify("The browser didn't allow copying; select the text instead", { error: true });
	}
}

/** The lists most pages need, loaded once by the root layout and kept current */
export const lists = {} as { agents: Live<Agent[]>; jobs: Live<Job[]>; targets: Live<Target[]> };
