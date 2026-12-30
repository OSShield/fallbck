<script lang="ts">
	import { can } from '#lib/api.ts';
	import { dateTime } from '#lib/format.ts';
	import LabelBadges from '#lib/LabelBadges.svelte';
	import { Live } from '#lib/live.svelte.ts';
	import Loading from '#lib/Loading.svelte';
	import MenuPage from '#lib/MenuPage.svelte';
	import { settings } from '#lib/settings.ts';
	import { shortKey } from '#lib/settings/payload.ts';
	import type { Ring } from '#lib/settings/RingForm.svelte';
	// Rings have no events of their own; a datastore event may change who uses them
	const rings = new Live<Ring[] | null>(() => '/keyrings', ['target']);
</script>

<MenuPage menu="Settings" groups={settings()} title="Key rings" intro="The keys agents encrypt backups with. Datastores on the same ring share a key and deduplicate against each other.">
	{#snippet action()}{#if can('keyrings:write')}<a class="fb-btn fb-btn--primary" href="/ui/settings/keyrings/new">Add key ring</a>{/if}{/snippet}
	<section class="fb-frame scroll" aria-label="Key rings">
		<Loading of={rings}>
			{#snippet children(all)}
				{#if all?.length}
					<table>
						<thead><tr><th>Name</th><th>Active key</th><th class="wide-cell">Since</th><th>Datastores</th><th class="wide-cell">Recovery key</th></tr></thead>
						<tbody>
							{#each all as r (r.id)}
								{@const hidden = r.target_count - r.targets.length}
								<tr>
									<td><a class="fb-row__title" href="/ui/settings/keyrings/{r.id}">{r.name}</a><div class="badges"><LabelBadges labels={r.labels} /></div></td>
									<td>{#if r.key_fingerprint}<code title={r.key_fingerprint}>{shortKey(r.key_fingerprint).slice(0, 11)}</code>{:else}None{/if}</td>
									<td class="wide-cell">{dateTime(r.key_created_at)}</td>
									<td>{r.targets.join(', ')}{#if hidden}<span class="num">{r.targets.length ? ' and ' : ''}{hidden} you can't see</span>{:else if !r.target_count}<span class="num">None</span>{/if}</td>
									<td class="wide-cell">{r.master_public_key ? 'Yes' : 'No'}</td>
								</tr>
							{/each}
						</tbody>
					</table>
				{:else}
					<div class="pad"><div class="fb-empty"><strong>No key rings yet</strong><span class="fb-muted">You get one when you turn on encryption for a datastore.</span></div></div>
				{/if}
			{/snippet}
		</Loading>
	</section>
</MenuPage>
