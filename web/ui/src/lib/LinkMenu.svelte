<!-- The side menu as a page of its own, for phones -->
<script lang="ts">
	import Icon from './Icon.svelte';
	import { visible, type Group } from './settings.ts';
	let { groups }: { groups: Group[] } = $props();
</script>

{#each visible(groups) as [group, links] (group)}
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
