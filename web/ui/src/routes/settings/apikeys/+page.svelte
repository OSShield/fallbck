<script lang="ts">
	import { api } from '#lib/api.ts';
	import { ago, dateTime } from '#lib/format.ts';
	import { act, clock, Live, notify } from '#lib/live.svelte.ts';
	import Loading from '#lib/Loading.svelte';
	import MenuPage from '#lib/MenuPage.svelte';
	import { settings } from '#lib/settings.ts';

	interface Key { id: string; name: string; role: string; selector: string; created_by: string; created_at: string; last_used_at?: string; expires_at?: string; revoked_at?: string }
	const keys = new Live<Key[]>(() => '/apikeys', []);
	let old = $state(false);
	const status = (k: Key) => (k.revoked_at ? 'Revoked' : k.expires_at && Date.parse(k.expires_at) <= clock.now ? 'Expired' : 'Active');
	const active = $derived((keys.data ?? []).filter((k) => status(k) === 'Active'));
	const revoke = (k: Key) =>
		confirm(`Revoke ${k.name}? Whatever uses it loses access right away.`) &&
		act(async () => {
			await api(`/apikeys/${k.id}`, { method: 'DELETE' });
			notify(`${k.name} revoked`);
			keys.reload();
		});
</script>

<MenuPage menu="Settings" groups={settings()} title="API keys" intro="For fallbck-ctl, scripts and other systems that use the API. A key can never do more than the person who made it.">
	{#snippet action()}<a class="fb-btn fb-btn--primary" href="/ui/settings/apikeys/new">Make an API key</a>{/snippet}
	<section class="fb-frame scroll" aria-label="API keys">
		<Loading of={keys}>
			{#snippet children(all)}
				{@const shown = old ? all : active}
				{#if shown.length}
					<table>
						<thead><tr><th>Name</th><th>Role</th><th class="wide-cell">On</th><th class="wide-cell">Last used</th><th class="wide-cell">Expires</th><th>Status</th><th></th></tr></thead>
						<tbody>
							{#each shown as k (k.id)}
								<tr>
									<td><strong>{k.name}</strong><br /><small>{k.created_by}, {dateTime(k.created_at)}</small></td>
									<td>{k.role}</td>
									<td class="wide-cell">{#if k.selector}<code>{k.selector}</code>{:else}Everything{/if}</td>
									<td class="wide-cell" title={dateTime(k.last_used_at)}>{ago(k.last_used_at, clock.now)}</td>
									<td class="wide-cell" title={dateTime(k.expires_at)}>{ago(k.expires_at, clock.now)}</td>
									<td class={status(k) === 'Active' ? 'good' : 'num'}>{status(k)}</td>
									<td class="right">{#if status(k) !== 'Revoked'}<button type="button" class="fb-btn" aria-label="Revoke {k.name}" onclick={() => revoke(k)}>Revoke</button>{/if}</td>
								</tr>
							{/each}
						</tbody>
					</table>
				{:else}
					<div class="pad"><div class="fb-empty"><strong>No active API keys</strong></div></div>
				{/if}
				{#if all.length > active.length}
					<div class="fb-list__foot"><button type="button" class="fb-link" onclick={() => (old = !old)}>{old ? 'Hide' : 'Show'} {all.length - active.length} revoked or expired</button></div>
				{/if}
			{/snippet}
		</Loading>
	</section>
</MenuPage>
