<script lang="ts">
	import Icon, { type IconName } from './Icon.svelte';
	// kind: what it is, for screen readers ("Agent: db-01")
	let { icon, kind = '', text, look = '' }: { icon?: IconName; kind?: string; text: string; look?: string } = $props();
</script>

<span class="fb-badge {look && `fb-badge--${look}`}">
	{#if icon}<Icon name={icon} />{/if}{#if kind}<span class="fb-sr">{kind}: </span>{/if}{text}
</span>
