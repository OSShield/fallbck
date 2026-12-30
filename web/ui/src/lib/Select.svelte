<!-- A filter in a list's bar: a native select that reads "Type ▾" until something is picked -->
<script lang="ts">
	let { label, value, options, onchange }: {
		label: string; value: string; options: (string | [value: string, label: string])[]; onchange: (v: string) => void;
	} = $props();
	const pairs = $derived(options.map((o): [string, string] => (typeof o === 'string' ? [o, o] : o)));
</script>

<select class="pick" class:set={value} aria-label={label} {value} onchange={(e) => onchange(e.currentTarget.value)}>
	<option value="">{value ? `Any ${label.toLowerCase()}` : label}</option>
	{#each pairs as [v, l] (v)}<option value={v}>{l}</option>{/each}
	{#if value && !pairs.some(([v]) => v === value)}<option {value}>{value}</option>{/if}
</select>
