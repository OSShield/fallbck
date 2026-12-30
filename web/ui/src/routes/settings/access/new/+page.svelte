<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { api, ApiError } from '#lib/api.ts';
	import ErrorBox from '#lib/ErrorBox.svelte';
	import { Live, notify } from '#lib/live.svelte.ts';
	import Loading from '#lib/Loading.svelte';
	import SelectorField from '#lib/settings/SelectorField.svelte';

	const roles = new Live<{ name: string; description: string }[]>(() => '/rbac/roles', []);
	const seen = new Live<{ subjects: { kind: string; value: string }[] | null; binding_claims: string[] | null }>(() => '/rbac/subjects', []);
	const claims = $derived(seen.data?.binding_claims ?? []);
	const s = $state({ kind: 'user', subject: '', role: page.url.searchParams.get('role') ?? 'viewer', selector: '' });
	const kinds = $derived<Record<string, [label: string, example: string, hint: string]>>({
		user: ['Email', 'alice@example.com', 'The email address from the identity provider. It has to be verified there.'],
		group: ['Group', 'backup-operators', "A value of the identity provider's groups claim."],
		claim: ['Claim', `${claims[0] ?? 'roles'}=Backup.Admin`, claims.length ? `claim=value. This server reads ${claims.join(', ')}.` : 'This server reads no claims: auth.oidc.binding_claims is empty.']
	});
	let error = $state<ApiError>();
	let busy = $state(false);
	async function give(e: SubmitEvent) {
		e.preventDefault();
		[busy, error] = [true, undefined];
		try {
			await api('/rbac/bindings', { method: 'POST', body: $state.snapshot(s) });
			notify(`${s.subject} is now ${s.role}`);
			await goto('/ui/settings/access');
		} catch (err) {
			error = err as ApiError;
		}
		busy = false;
	}
</script>

<svelte:head><title>Give access | FallBCK</title></svelte:head>
<div class="head detail"><h1><a class="fb-link" href="/ui/settings/access">Users and roles</a> / <strong>Give access</strong></h1></div>
<Loading of={roles}>
	{#snippet children(all)}
		<form class="jobform" onsubmit={give}>
			<section>
				<div class="grid2">
					<label class="fb-field">To a
						<select class="fb-select" bind:value={s.kind}><option value="user">User</option><option value="group">Group</option><option value="claim">Claim value</option></select>
					</label>
					<label class="fb-field"><span>{kinds[s.kind][0]}&nbsp;*</span>
						<input class="fb-input" bind:value={s.subject} required autocomplete="off" list="subjects" placeholder={kinds[s.kind][1]} />
						<span class="fb-field__hint">{kinds[s.kind][2]}</span>
					</label>
					<datalist id="subjects">{#each (seen.data?.subjects ?? []).filter((x) => x.kind === s.kind) as x (x.value)}<option value={x.value}></option>{/each}</datalist>
				</div>
				<label class="fb-field">Role
					<select class="fb-select" bind:value={s.role}>{#each all as r (r.name)}<option value={r.name}>{r.name}</option>{/each}</select>
					<span class="fb-field__hint">{all.find((r) => r.name === s.role)?.description}</span>
				</label>
				<SelectorField bind:value={s.selector} />
			</section>
			{#if error}<ErrorBox {error} />{/if}
			<div class="foot"><a class="fb-btn" href="/ui/settings/access">Cancel</a><button type="submit" class="fb-btn fb-btn--primary" disabled={busy}>Give access</button></div>
		</form>
	{/snippet}
</Loading>
