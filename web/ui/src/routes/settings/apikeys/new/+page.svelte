<script lang="ts">
	import { api, ApiError } from '#lib/api.ts';
	import Code from '#lib/Code.svelte';
	import ErrorBox from '#lib/ErrorBox.svelte';
	import { Live } from '#lib/live.svelte.ts';
	import Loading from '#lib/Loading.svelte';
	import SelectorField from '#lib/settings/SelectorField.svelte';

	const roles = new Live<{ name: string; description: string }[]>(() => '/apikeys/roles', []);
	const s = $state({ name: '', role: 'viewer', selector: '', days: null as number | null });
	// Only this answer has the key itself
	let made = $state.raw<{ name: string; raw_key: string }>();
	let error = $state<ApiError>();
	let busy = $state(false);
	async function make(e: SubmitEvent) {
		e.preventDefault();
		[busy, error] = [true, undefined];
		try {
			const { days, ...body } = $state.snapshot(s);
			made = await api('/apikeys', { method: 'POST', body: { ...body, expires_at: days ? new Date(Date.now() + days * 86400e3) : undefined } });
		} catch (err) {
			error = err as ApiError;
		}
		busy = false;
	}
</script>

<svelte:head><title>Make an API key | FallBCK</title></svelte:head>
<div class="head detail"><h1><a class="fb-link" href="/ui/settings/apikeys">API keys</a> / <strong>Make an API key</strong></h1></div>
{#if made}
	<div class="jobform">
		<section>
			<h2 class="fb-display">Copy the key now</h2>
			<p>It isn't shown again. Send it as <code>Authorization: Bearer &lt;key&gt;</code>, or set <code>FALLBCK_API_KEY</code> for fallbck-ctl.</p>
			<Code title={made.name} text={made.raw_key} />
			<div class="foot"><a class="fb-btn fb-btn--primary" href="/ui/settings/apikeys">Done</a></div>
		</section>
	</div>
{:else}
	<Loading of={roles}>
		{#snippet children(all)}
			<form class="jobform" onsubmit={make}>
				<section>
					<label class="fb-field">Name&nbsp;*<input class="fb-input" bind:value={s.name} required placeholder="ci-pipeline" /></label>
					<div class="grid2">
						<label class="fb-field">Role
							<select class="fb-select" bind:value={s.role}>{#each all as r (r.name)}<option value={r.name}>{r.name}</option>{/each}</select>
							<span class="fb-field__hint">{all.find((r) => r.name === s.role)?.description}</span>
						</label>
						<label class="fb-field">Days until it expires<input class="fb-input" type="number" min="1" max="3650" bind:value={s.days} placeholder="Never" /></label>
					</div>
					<SelectorField bind:value={s.selector} />
				</section>
				{#if error}<ErrorBox {error} />{/if}
				<div class="foot"><a class="fb-btn" href="/ui/settings/apikeys">Cancel</a><button type="submit" class="fb-btn fb-btn--primary" disabled={busy}>Make key</button></div>
			</form>
		{/snippet}
	</Loading>
{/if}
