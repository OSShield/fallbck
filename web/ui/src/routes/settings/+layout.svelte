<!-- Every page and item starts fresh, so nothing from the last one lingers -->
<script lang="ts">
	import { page } from '$app/state';
	let { children } = $props();
</script>

{#key page.url.pathname}{@render children()}{/key}
