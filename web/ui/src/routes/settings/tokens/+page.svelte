<script lang="ts">
	import { api } from '#lib/api.ts';
	import { ago, dateTime, type Labels } from '#lib/format.ts';
	import LabelBadges from '#lib/LabelBadges.svelte';
	import { act, clock, Live, notify } from '#lib/live.svelte.ts';
	import Loading from '#lib/Loading.svelte';
	import MenuPage from '#lib/MenuPage.svelte';
	import { settings } from '#lib/settings.ts';

	interface Token { id: string; name: string; max_uses: number; uses_count: number; expires_at: string; created_at: string; agent_id?: string; agent_hostname?: string; labels: Labels }
	// An enrollment uses a token, and writes an agent
	const tokens = new Live<Token[]>(() => '/tokens', ['agent']);
	let old = $state(false);
	const status = (t: Token) => (t.uses_count >= t.max_uses ? 'Used' : Date.parse(t.expires_at) <= clock.now ? 'Expired' : 'Active');
	const active = $derived((tokens.data ?? []).filter((t) => status(t) === 'Active'));

	const revoke = (t: Token) =>
		(status(t) !== 'Active' || confirm(`Revoke ${t.name}? No more agents can join with it. Those that already did stay.`)) &&
		act(async () => {
			await api(`/tokens/${t.id}`, { method: 'DELETE' });
			notify(`${t.name} ${status(t) === 'Active' ? 'revoked' : 'removed'}`);
			tokens.reload();
		});
</script>

<MenuPage menu="Settings" groups={settings()} title="Enrollment tokens" intro="A token lets new agents join this server. For a single host, Add agent makes one and shows you the commands.">
	{#snippet action()}<div class="actions"><a class="fb-btn" href="/ui/agents/new">Add agent</a><a class="fb-btn fb-btn--primary" href="/ui/settings/tokens/new">Make a token</a></div>{/snippet}
	<section class="fb-frame scroll" aria-label="Enrollment tokens">
		<Loading of={tokens}>
			{#snippet children(all)}
				{@const shown = old ? all : active}
				{#if shown.length}
					<table>
						<thead><tr><th>Name</th><th>Uses</th><th class="wide-cell">Last used by</th><th class="wide-cell">Expires</th><th>Status</th><th></th></tr></thead>
						<tbody>
							{#each shown as t (t.id)}
								<tr>
									<td><strong>{t.name}</strong><div class="badges"><LabelBadges labels={t.labels} /></div></td>
									<td>{t.uses_count} of {t.max_uses}</td>
									<td class="wide-cell">{#if t.agent_hostname}<a class="fb-link" href="/ui/agents/{t.agent_id}">{t.agent_hostname}</a>{:else if t.agent_id}A deleted agent{:else}–{/if}</td>
									<td class="wide-cell" title={dateTime(t.expires_at)}>{ago(t.expires_at, clock.now)}</td>
									<td class={status(t) === 'Active' ? 'good' : 'num'}>{status(t)}</td>
									<td class="right"><button type="button" class="fb-btn" aria-label="{status(t) === 'Active' ? 'Revoke' : 'Remove'} {t.name}" onclick={() => revoke(t)}>{status(t) === 'Active' ? 'Revoke' : 'Remove'}</button></td>
								</tr>
							{/each}
						</tbody>
					</table>
				{:else}
					<div class="pad"><div class="fb-empty"><strong>No active tokens</strong><span class="fb-muted">Tokens stop working once they're used up or expired.</span></div></div>
				{/if}
				{#if all.length > active.length}
					<div class="fb-list__foot"><button type="button" class="fb-link" onclick={() => (old = !old)}>{old ? 'Hide' : 'Show'} {all.length - active.length} used or expired</button></div>
				{/if}
			{/snippet}
		</Loading>
	</section>
</MenuPage>
