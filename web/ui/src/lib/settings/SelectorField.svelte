<!-- A label selector. The server says how it reads it, so this shows exactly what gets stored. -->
<script lang="ts">
	import { api } from '#lib/api.ts';
	import { describe, type Requirement } from './payload.ts';
	let { value = $bindable() }: { value: string } = $props();
	let reads = $state(describe([]));
	let bad = $state(false);

	$effect(() => {
		const q = value.trim();
		let stale = false;
		const timer = setTimeout(async () => {
			try {
				const text = q ? describe((await api<{ requirements: Requirement[] }>('/rbac/selector?q=' + encodeURIComponent(q))).requirements ?? []) : describe([]);
				if (!stale) [reads, bad] = [text, false];
			} catch (e) {
				if (!stale) [reads, bad] = [(e as Error).message, true];
			}
		}, 250);
		return () => {
			stale = true;
			clearTimeout(timer);
		};
	});
</script>

<label class="fb-field">On objects with these labels
	<input class="fb-input fb-input--mono" autocomplete="off" placeholder="team=web, env in (prod, stage), !legacy" bind:value />
	<span class={bad ? 'fb-field__error' : 'fb-field__hint'} role="status">{reads}</span>
	<span class="fb-field__hint">Blank means everything. Separate conditions with commas; all of them must hold: <code>key=value</code>, <code>key!=value</code>, <code>key in (a, b)</code>, <code>key notin (a, b)</code>, <code>key</code>, <code>!key</code>. Roles that manage access, API keys or Temporal only work on everything.</span>
</label>
