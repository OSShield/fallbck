<!-- Text to copy: a command, or a secret that's shown once -->
<script lang="ts">
	import { copy } from './live.svelte.ts';
	let { title = 'shell', text }: { title?: string; text: string } = $props();
</script>

<div class="fb-code">
	<div class="fb-code__bar"><span>{title}</span><button type="button" class="fb-code__copy" onclick={() => copy(text)}>Copy</button></div>
	<pre>{text}</pre>
</div>
