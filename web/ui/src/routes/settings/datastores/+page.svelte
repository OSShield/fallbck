<script lang="ts">
	import { can } from '#lib/api.ts';
	import { bytes } from '#lib/format.ts';
	import LabelBadges from '#lib/LabelBadges.svelte';
	import { lists } from '#lib/live.svelte.ts';
	import Loading from '#lib/Loading.svelte';
	import MenuPage from '#lib/MenuPage.svelte';
	import { settings } from '#lib/settings.ts';
	import { tokenState } from '#lib/settings/payload.ts';
</script>

<MenuPage menu="Settings" groups={settings()} title="Datastores" intro="Proxmox Backup Server datastores that jobs write to. FallBCK only needs a token with Datastore.Backup; retention is a prune job in PBS.">
	{#snippet action()}{#if can('targets:write')}<a class="fb-btn fb-btn--primary" href="/ui/settings/datastores/new">Add datastore</a>{/if}{/snippet}
	<section class="fb-frame scroll" aria-label="Datastores">
		<Loading of={lists.targets}>
			{#snippet children(all)}
				{#if all.length}
					<table>
						<thead><tr><th>Name</th><th class="wide-cell">Endpoint</th><th class="wide-cell">Namespace</th><th class="wide-cell">Encryption</th><th class="right">Used</th><th>Status</th></tr></thead>
						<tbody>
							{#each all as t (t.id)}
								{@const [label, look, about] = tokenState(t.token_check)}
								{@const u = t.token_check?.usage}
								<tr>
									<td><a class="fb-row__title" href="/ui/settings/datastores/{t.id}">{t.name}</a><div class="badges"><LabelBadges labels={t.labels} /></div></td>
									<td class="wide-cell"><code>{t.endpoint.replace(/^https:\/\//, '')} / {t.datastore}</code></td>
									<td class="wide-cell">{t.namespace || 'root'}</td>
									<td class="wide-cell">{#if t.encryption_mode === 'encrypt'}{#if can('keyrings:read')}<a class="fb-link" href="/ui/settings/keyrings/{t.key_ring_id}">{t.key_ring_name}</a>{:else}{t.key_ring_name}{/if}{:else}<span class="num">Off</span>{/if}</td>
									<td class="right">{u ? `${bytes(u.used)} of ${bytes(u.total)}` : '–'}</td>
									<td><span class={look}>{label}</span>{#if about}<br /><small>{about}</small>{/if}</td>
								</tr>
							{/each}
						</tbody>
					</table>
				{:else}
					<div class="pad"><div class="fb-empty"><strong>No datastores yet</strong><span class="fb-muted">Add the Proxmox Backup Server datastore your jobs should write to.</span>
						{#if can('targets:write')}<a class="fb-btn fb-btn--primary" href="/ui/settings/datastores/new">Add datastore</a>{/if}</div></div>
				{/if}
			{/snippet}
		</Loading>
	</section>
</MenuPage>
