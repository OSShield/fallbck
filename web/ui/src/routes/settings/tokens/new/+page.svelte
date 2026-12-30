<script lang="ts">
	import { api, ApiError } from '#lib/api.ts';
	import Code from '#lib/Code.svelte';
	import ErrorBox from '#lib/ErrorBox.svelte';
	import { dateTime } from '#lib/format.ts';
	import LabelsField from '#lib/LabelsField.svelte';

	const s = $state({ name: '', max_uses: 1, days: 7, labels: {} as Record<string, string> });
	// Only this answer has the token itself
	let made = $state.raw<{ raw_token: string; expires_at: string; max_uses: number }>();
	let error = $state<ApiError>();
	let busy = $state(false);
	async function make(e: SubmitEvent) {
		e.preventDefault();
		[busy, error] = [true, undefined];
		try {
			const { days, ...body } = $state.snapshot(s);
			made = await api('/tokens', { method: 'POST', body: { ...body, expires_at: new Date(Date.now() + days * 86400e3) } });
		} catch (err) {
			error = err as ApiError;
		}
		busy = false;
	}
</script>

<svelte:head><title>Make an enrollment token | FallBCK</title></svelte:head>
<div class="head detail"><h1><a class="fb-link" href="/ui/settings/tokens">Enrollment tokens</a> / <strong>Make a token</strong></h1></div>
{#if made}
	<div class="jobform">
		<section>
			<h2 class="fb-display">Copy the token now</h2>
			<p>It isn't shown again. It works for {made.max_uses} agent{made.max_uses === 1 ? '' : 's'} until {dateTime(made.expires_at)}.</p>
			<Code title="Enrollment token" text={made.raw_token} />
			<div class="foot"><a class="fb-btn fb-btn--primary" href="/ui/settings/tokens">Done</a></div>
		</section>
	</div>
{:else}
	<form class="jobform" onsubmit={make}>
		<section>
			<label class="fb-field">Name&nbsp;*<input class="fb-input" bind:value={s.name} required placeholder="Web servers" /></label>
			<div class="grid2">
				<label class="fb-field">Agents that can use it&nbsp;*<input class="fb-input" type="number" min="1" required bind:value={s.max_uses} /></label>
				<label class="fb-field">Days until it expires&nbsp;*<input class="fb-input" type="number" min="1" max="3650" required bind:value={s.days} /></label>
			</div>
			<LabelsField bind:value={s.labels} hint="Every agent that joins with this token gets them." />
		</section>
		{#if error}<ErrorBox {error} />{/if}
		<div class="foot"><a class="fb-btn" href="/ui/settings/tokens">Cancel</a><button type="submit" class="fb-btn fb-btn--primary" disabled={busy}>Make token</button></div>
	</form>
{/if}
