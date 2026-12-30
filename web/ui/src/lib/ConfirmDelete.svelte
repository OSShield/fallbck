<!-- Deleting asks for the name; the browser's own dialog handles focus and Escape -->
<script lang="ts">
	import type { Snippet } from 'svelte';
	import Icon from './Icon.svelte';

	let { kind, name, children, onconfirm, instead }: {
		kind: string; name: string; children: Snippet;
		onconfirm: () => unknown; instead?: { label: string; action: () => unknown };
	} = $props();
	let dialog: HTMLDialogElement;
	let typed = $state('');
	let busy = $state(false);
	const id = $props.id();

	export function open() {
		typed = '';
		dialog.showModal();
	}
	async function run(action: () => unknown) {
		busy = true;
		await action();
		busy = false;
		dialog?.close(); // gone when the action left the page
	}
</script>

<dialog bind:this={dialog} class="fb-dialog" aria-labelledby={id}>
	<form onsubmit={(e) => { e.preventDefault(); if (typed === name) run(onconfirm); }}>
		<div class="fb-dialog__head">
			<h2 {id} class="fb-display">Delete {name}?</h2>
			<button type="button" class="fb-btn fb-btn--icon fb-btn--text" aria-label="Close" onclick={() => dialog.close()}><Icon name="close" /></button>
		</div>
		<div class="fb-dialog__body">
			{@render children()}
			<label class="fb-field"><span>Type <code>{name}</code> to confirm</span>
				<input class="fb-input fb-input--mono" autocomplete="off" bind:value={typed} /></label>
		</div>
		<div class="fb-dialog__foot">
			{#if instead}<button type="button" class="fb-btn fb-btn--lg" disabled={busy} onclick={() => run(instead.action)}>{instead.label}</button>{/if}
			<button type="button" class="fb-btn fb-btn--lg" onclick={() => dialog.close()}>Cancel</button>
			<button class="fb-btn fb-btn--lg fb-btn--danger-fill" disabled={busy || typed !== name}>Delete {kind}</button>
		</div>
	</form>
</dialog>
