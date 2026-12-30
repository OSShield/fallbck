<!-- A Sources or Settings page: the side menu, a title with one action, a sentence, the content -->
<script lang="ts">
	import type { Snippet } from 'svelte';
	import { page } from '$app/state';
	import { visible, type Group } from './settings.ts';
	let { menu, groups, title, intro, action, children }: {
		menu: string; groups: Group[]; title: string; intro: string; action?: Snippet; children: Snippet;
	} = $props();
</script>

<svelte:head><title>{title} | FallBCK</title></svelte:head>
<div class="with-menu">
	<nav class="fb-menu" aria-label={menu}>
		{#each visible(groups) as [group, links] (group)}
			<div class="fb-menu__group">{group}</div>
			{#each links as [href, label] (href)}<a {href} aria-current={page.url.pathname === href ? 'page' : undefined}>{label}</a>{/each}
		{/each}
	</nav>
	<div class="grow">
		<div class="head"><div><h1 class="fb-display">{title}</h1><p>{intro}</p></div>{@render action?.()}</div>
		{@render children()}
	</div>
</div>
