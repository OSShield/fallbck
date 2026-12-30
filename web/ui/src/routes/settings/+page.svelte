<script lang="ts">
	import LinkMenu from '#lib/LinkMenu.svelte';
	import { settings } from '#lib/settings.ts';
	import { sourceLinks } from '#lib/sources.ts';
</script>

<svelte:head><title>Settings | FallBCK</title></svelte:head>
<div class="head"><h1 class="fb-display">Settings</h1></div>
<LinkMenu groups={[sourceLinks, ...settings()]} />
