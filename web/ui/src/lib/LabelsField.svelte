<!-- Labels as "team=web env=prod". The text is kept as typed. -->
<script lang="ts">
	import { labelText, parseLabels } from './format.ts';
	let { value = $bindable(), hint }: { value: Record<string, string>; hint: string } = $props();
	let text = $state<string>();
</script>

<label class="fb-field">Labels
	<input class="fb-input fb-input--mono" placeholder="team=web env=prod"
		bind:value={() => text ?? Object.entries(value).map(labelText).join(' '), (v) => { text = v; value = parseLabels(v); }} />
	<span class="fb-field__hint">key=value, separated by spaces. {hint}</span>
</label>
