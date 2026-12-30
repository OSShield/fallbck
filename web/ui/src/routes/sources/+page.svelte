<script lang="ts">
	import LinkMenu from '#lib/LinkMenu.svelte';
	import { sourceLinks } from '#lib/sources.ts';
</script>

<svelte:head><title>Sources | FallBCK</title></svelte:head>
<div class="head"><div><h1 class="fb-display">Sources</h1><p>What jobs back up besides the hosts agents run on.</p></div></div>
<LinkMenu groups={[sourceLinks]} />
