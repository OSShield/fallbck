<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { dateTime, type Labels } from '#lib/format.ts';
	import LabelBadges from '#lib/LabelBadges.svelte';
	import { Live } from '#lib/live.svelte.ts';
	import Loading from '#lib/Loading.svelte';
	import MenuPage from '#lib/MenuPage.svelte';
	import { settings } from '#lib/settings.ts';

	interface Entry { id: number; at: string; actor_kind: string; actor: string; action: string; resource_kind: string; resource_id: string; resource_name: string; labels: Labels; source_ip: string; details?: unknown }
	// The filters are the API's own parameters, kept in the address
	const q = $derived(page.url.searchParams);
	const max = 500;
	const most = 5000;
	const query = (extra: Record<string, string>) => {
		const p = new URLSearchParams();
		for (const k of ['actor', 'action', 'resource', 'from', 'to']) if (q.get(k)) p.set(k, q.get(k)!);
		for (const [k, v] of Object.entries(extra)) v ? p.set(k, v) : p.delete(k);
		return '?' + p;
	};
	const limit = $derived(q.get('limit') ? most : max);
	const log = new Live<Entry[] | null>(() => '/audit' + query({ limit: String(limit) }), []);
	const set = (e: Event) => {
		const f = e.currentTarget as HTMLInputElement | HTMLSelectElement;
		goto(query({ [f.name]: f.value.trim() }), { replace: true, reset: false });
	};
	const resources = ['agent', 'job', 'run', 'target', 'keyring', 'tenant', 'connection', 'remote', 'token', 'apikey', 'role', 'binding', 'session', 'user'];
</script>

<MenuPage menu="Settings" groups={settings()} title="Audit log" intro="Every change, sign-in, revealed credential and key export, newest first. You see what's inside your access scope.">
	{#snippet action()}<a class="fb-btn" download href="/api/v1/audit{query({ format: 'csv', limit: String(most) })}">Download CSV</a>{/snippet}
	<div class="grid3" role="search">
		<label class="fb-field">Who<input class="fb-input" name="actor" value={q.get('actor') ?? ''} onchange={set} placeholder="alice@" /></label>
		<label class="fb-field">Action starts with<input class="fb-input" name="action" value={q.get('action') ?? ''} onchange={set} placeholder="job. or keyring.export" /></label>
		<label class="fb-field">Object
			<select class="fb-select" name="resource" value={q.get('resource') ?? ''} onchange={set}><option value="">Any</option>{#each resources as r (r)}<option>{r}</option>{/each}</select>
		</label>
		<label class="fb-field">From (UTC)<input class="fb-input" type="date" name="from" value={q.get('from') ?? ''} onchange={set} /></label>
		<label class="fb-field">Before (UTC)<input class="fb-input" type="date" name="to" value={q.get('to') ?? ''} onchange={set} /></label>
	</div>
	<section class="fb-frame scroll" aria-label="Audit log">
		<Loading of={log}>
			{#snippet children(all)}
				{#if all?.length}
					<table>
						<thead><tr><th class="when">Time</th><th>Who</th><th>Action</th><th class="wide-cell">Object</th><th class="wide-cell">Details</th></tr></thead>
						<tbody>
							{#each all as e (e.id)}
								<tr>
									<td>{dateTime(e.at)}</td>
									<td>{e.actor || '–'}<br /><small>{[e.actor_kind, e.source_ip].filter(Boolean).join(' · ')}</small></td>
									<td class="nowrap"><code>{e.action}</code></td>
									<td class="wide-cell" title={e.resource_id}>{e.resource_name || e.resource_id || '–'}<br /><small>{e.resource_kind}</small><div class="badges"><LabelBadges labels={e.labels} /></div></td>
									<td class="wide-cell">{#if e.details}<code>{JSON.stringify(e.details)}</code>{/if}</td>
								</tr>
							{/each}
						</tbody>
					</table>
				{:else}<p class="pad fb-muted">Nothing matches.</p>{/if}
				<div class="fb-list__foot">
					<span>{all?.length === limit ? `The newest ${limit}` : `${all?.length ?? 0} entries`}</span>
					{#if all?.length === max && limit === max}<a class="fb-link" href={query({ limit: String(most) })}>Show up to {most}</a>{:else if all?.length === most}<span>Narrow it down by date to see older ones</span>{/if}
				</div>
			{/snippet}
		</Loading>
	</section>
</MenuPage>
