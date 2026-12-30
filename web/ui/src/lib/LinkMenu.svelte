<!-- Links to pages, grouped; some only exist in the current UI so far -->
<script lang="ts">
	import { can } from './api';
	import Icon from './Icon.svelte';
	let { groups }: { groups: [group: string, links: [href: string, label: string, about: string, perm: string][]][] } = $props();
	const visible = $derived(groups.map(([g, links]) => [g, links.filter((l) => !l[3] || can(l[3]))] as const).filter(([, links]) => links.length));
</script>

{#each visible as [group, links] (group)}
	<section class="fb-frame narrow-page">
		<div class="fb-frame__head"><h2 class="fb-frame__title">{group}</h2></div>
		<ul class="rows">
			{#each links as [href, label, about] (href)}
				<li class="fb-row">
					<div class="fb-row__main"><a class="fb-row__title" {href}>{label}</a><div class="fb-row__meta">{about}</div></div>
					<Icon name="right" />
				</li>
			{/each}
		</ul>
	</section>
{/each}
