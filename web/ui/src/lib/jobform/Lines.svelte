<!-- A list edited one item per line. The text is kept as typed, so a new empty line stays put. -->
<script lang="ts">
	import { lines } from './payload.ts';
	let { value = $bindable(), label, hint = '', placeholder = '', rows = 2, required = false }: {
		value: string[]; label: string; hint?: string; placeholder?: string; rows?: number; required?: boolean;
	} = $props();
	let text = $state<string>();
</script>

<label class="fb-field">
	<span>{label}{#if required}&nbsp;*{/if}</span>
	<textarea class="fb-input fb-input--mono" {rows} {placeholder} {required}
		bind:value={() => text ?? value.join('\n'), (v) => { text = v; value = lines(v); }}></textarea>
	{#if hint}<span class="fb-field__hint">{hint}</span>{/if}
</label>
