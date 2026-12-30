<!-- Every kind and item gets a fresh page, so nothing from the last one lingers -->
<script lang="ts">
	import { page } from '$app/state';
	let { children } = $props();
</script>

{#key page.url.pathname}{@render children()}{/key}
