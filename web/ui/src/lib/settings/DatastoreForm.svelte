<!-- Add or edit a datastore ("target" in the API) -->
<script lang="ts">
	import { goto } from '$app/navigation';
	import { api, ApiError, can, type Target } from '#lib/api.ts';
	import Code from '#lib/Code.svelte';
	import ConfirmDelete from '#lib/ConfirmDelete.svelte';
	import ErrorBox from '#lib/ErrorBox.svelte';
	import { dateTime } from '#lib/format.ts';
	import Check from '#lib/jobform/Check.svelte';
	import LabelsField from '#lib/LabelsField.svelte';
	import { act, Live, lists, notify } from '#lib/live.svelte.ts';
	import { aclPath, blankTarget, fromTarget, shortKey, targetPayload, tokenState, type TokenCheck } from './payload.ts';

	/** The stored datastore, kept current; the form itself starts from the first one */
	let { current }: { current?: Target } = $props();
	const write = can('targets:write');
	// svelte-ignore state_referenced_locally
	let saved = $state.raw(current ? fromTarget(current) : blankTarget);
	// svelte-ignore state_referenced_locally
	let s = $state(structuredClone(saved));
	const dirty = $derived(JSON.stringify(s) !== JSON.stringify(saved));
	let busy = $state(false);
	let error = $state<ApiError>();
	let confirmDelete = $state<ConfirmDelete>();

	const rings = new Live<{ id: string; name: string; key_fingerprint?: string; target_count: number }[]>(() => (can('keyrings:read') ? '/keyrings' : null), ['target']);
	// The ring it's on stays a choice when this role can't list it
	const choices = $derived([
		...(saved.key_ring_id && !rings.data?.some((r) => r.id === saved.key_ring_id) ? [{ id: saved.key_ring_id, name: current?.key_ring_name ?? 'Current key ring', target_count: 0 }] : []),
		...(rings.data ?? [])
	] as NonNullable<typeof rings.data>);
	const jobs = $derived((lists.jobs.data ?? []).filter((j) => j.target_id === saved.id).length);

	async function save(e: SubmitEvent) {
		e.preventDefault();
		[busy, error] = [true, undefined];
		try {
			const t = await api<Target>(s.id ? `/targets/${s.id}` : '/targets', { method: s.id ? 'PUT' : 'POST', body: targetPayload($state.snapshot(s)) });
			notify(`${t.name} ${s.id ? 'saved' : 'added'}`);
			// A key nobody has a copy of yet: the next thing to do is export it
			const newRing = t.encryption_mode === 'encrypt' && !s.key_ring_id;
			if (newRing && can('keyrings:read')) await goto(`/ui/settings/keyrings/${t.key_ring_id}?new=1`);
			else if (!s.id) await goto(`/ui/settings/datastores/${t.id}`, { replace: true });
			else {
				saved = fromTarget(t);
				s = structuredClone(saved);
			}
		} catch (err) {
			error = err instanceof ApiError ? err : new ApiError(String(err));
		} finally {
			busy = false;
		}
	}

	const remove = () =>
		act(async () => {
			await api(`/targets/${saved.id}`, { method: 'DELETE' });
			notify(`${saved.name} deleted`);
			await goto('/ui/settings/datastores');
		});

	let checked = $state.raw<TokenCheck>();
	let checking = $state(false);
	// The newer of the check just made here and the stored one
	const check = $derived(checked && (checked.checked_at ?? '') > (current?.token_check?.checked_at ?? '') ? checked : current?.token_check);
	const verdict = $derived(tokenState(check));
	async function checkToken() {
		checking = true;
		checked = await act(() => api<TokenCheck>(`/targets/${saved.id}/token-check`, { method: 'POST' }));
		checking = false;
	}
	const fix = $derived.by(() => {
		const auth = `--auth-id '${check?.token_id || '<token id>'}'`;
		return `proxmox-backup-manager acl list\nproxmox-backup-manager acl update ${aclPath(saved)} DatastoreBackup ${auth}\n# for each other entry of the token:\nproxmox-backup-manager acl update <path> <role> ${auth} --delete`;
	});

	let clone = $state({ name: '', namespace: '' });
	const addNamespace = (e: SubmitEvent) => {
		e.preventDefault();
		return act(async () => {
			const t = await api<Target>(`/targets/${saved.id}/clone`, { method: 'POST', body: $state.snapshot(clone) });
			notify(`${t.name} added`);
			await goto(`/ui/settings/datastores/${t.id}`);
		});
	};
</script>

<div class="head detail"><h1><a class="fb-link" href="/ui/settings/datastores">Datastores</a> / <strong>{saved.id ? saved.name : 'Add datastore'}</strong></h1></div>

<form class="jobform" onsubmit={save} oninvalidcapture={(e) => (e.target as HTMLElement).closest('details')?.setAttribute('open', '')}>
	{#if saved.id && !write}<p class="fb-muted">You can look at this datastore, but your role can't change it.</p>{/if}
	<fieldset class="fields" disabled={!write}>
		<section>
			<label class="fb-field">Name&nbsp;*<input class="fb-input" bind:value={s.name} required placeholder="pbs-main" /></label>
			<label class="fb-field">PBS address&nbsp;*<input class="fb-input fb-input--mono" type="url" bind:value={s.endpoint} required placeholder="https://pbs.example.com:8007" /></label>
			<div class="grid2">
				<label class="fb-field">Datastore&nbsp;*<input class="fb-input fb-input--mono" bind:value={s.datastore} required placeholder="main" /></label>
				<label class="fb-field">Namespace<input class="fb-input fb-input--mono" bind:value={s.namespace} placeholder="production" /><span class="fb-field__hint">It has to exist in PBS. Blank is the root. Every backup lands here; agents can't change it.</span></label>
			</div>
			<label class="fb-field"><span>API token{#if !s.has_token}&nbsp;*{/if}</span>
				<input class="fb-input" type="password" autocomplete="new-password" bind:value={s.auth_token} required={!s.has_token} placeholder={s.has_token ? 'Leave blank to keep the stored token' : 'user@pbs!fallbck:xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx'} />
				<span class="fb-field__hint">user@realm!tokenid:secret, with the DatastoreBackup role on the datastore and nothing else. Sealed on the server; agents only get it for jobs that connect directly to PBS.</span>
			</label>
			<label class="fb-field">Certificate fingerprint<input class="fb-input fb-input--mono" bind:value={s.fingerprint} placeholder="aa:bb:cc:…" /><span class="fb-field__hint">For a self-signed certificate. PBS shows it on its dashboard.</span></label>
			<Check bind:checked={s.tls_verify} label="Verify the TLS certificate" />
		</section>

		<section>
			<h2 class="fb-display">Encryption</h2>
			<fieldset class="group">
				<label class="fb-check"><input type="radio" name="enc" checked={s.encryption_mode !== 'encrypt'} onchange={() => (s.encryption_mode = 'none')} /><span>Off<span class="fb-check__desc">Anyone who can read the datastore can read the backups.</span></span></label>
				<label class="fb-check"><input type="radio" name="enc" checked={s.encryption_mode === 'encrypt'} onchange={() => (s.encryption_mode = 'encrypt')} /><span>Encrypt on the agent<span class="fb-check__desc">AES-256-GCM. PBS never sees what's inside.</span></span></label>
			</fieldset>
			{#if s.encryption_mode === 'encrypt'}
				<label class="fb-field">Key ring
					<select class="fb-select" bind:value={s.key_ring_id}>
						{#if !saved.key_ring_id}<option value="">Make a new one for this datastore</option>{/if}
						{#each choices as r (r.id)}<option value={r.id}>{r.name}{r.key_fingerprint ? ` (${shortKey(r.key_fingerprint).slice(0, 11)})` : ''}</option>{/each}
					</select>
					<span class="fb-field__hint">Datastores on the same ring share a key, so their backups deduplicate against each other.
						{#if saved.key_ring_id && can('keyrings:read')}<a class="fb-link" href="/ui/settings/keyrings/{saved.key_ring_id}">Export or rotate the key</a>{/if}</span>
				</label>
				{#if !s.key_ring_id}<p class="small">You get to export the key right after saving. Without that file, or the server's database and master key, nothing here can be restored.</p>{/if}
				{#if saved.encryption_mode === 'encrypt' && s.key_ring_id !== saved.key_ring_id}<p class="small warn">New backups won't deduplicate against the ones written with the old ring. Keep the old ring for as long as you keep those.</p>{/if}
			{:else if saved.encryption_mode === 'encrypt'}
				<p class="small warn">New backups will be readable to anyone with access to the datastore. The key ring stays for the backups already there.</p>
			{/if}
		</section>

		<section>
			{#key saved}<LabelsField bind:value={s.labels} hint="They decide who can see and use this datastore; you can only set labels inside your own access scope." />{/key}
			<details class="advanced">
				<summary>Advanced</summary>
				<label class="fb-field">Archive format
					<select class="fb-select" bind:value={s.pxar_format}><option value="v1">pxar v1 with a catalog, browsable everywhere</option><option value="v2">pxar v2, split metadata (PBS 3.2 or newer, deduplicates better)</option></select>
				</label>
			</details>
		</section>
	</fieldset>
	{#if error}<ErrorBox {error} />{/if}
	{#if write}
		<div class="foot">
			<a class="fb-btn" href="/ui/settings/datastores">{saved.id && !dirty ? 'Back' : 'Cancel'}</a>
			<button type="submit" class="fb-btn fb-btn--primary" disabled={busy || (!!saved.id && !dirty)}>{saved.id ? 'Save changes' : 'Add datastore'}</button>
		</div>
	{/if}
</form>

{#if saved.id}
	<div class="jobform">
		<section>
			<h2 class="fb-display">Token check</h2>
			<div><strong class={verdict[1]}>{verdict[0]}</strong>{#if check?.checked_at}<span class="fb-muted"> · {dateTime(check.checked_at)}</span>{/if}
				{#if verdict[2]}<p class="fb-muted">{verdict[2]}</p>{/if}</div>
			{#if check?.findings?.length}<ul class="bullets">{#each check.findings as f (f.path + f.problem)}<li><code>{f.path}</code>: {f.problem}</li>{/each}</ul>{/if}
			{#if check && ['excess', 'missing'].includes(check.status)}<p>Give the token only the DatastoreBackup role. On the PBS server:</p><Code text={fix} />{/if}
			{#if write}<div><button type="button" class="fb-btn" disabled={checking || dirty} onclick={checkToken}>{checking ? 'Checking…' : 'Check now'}</button></div>{/if}
		</section>

		{#if write}
			<form onsubmit={addNamespace}>
				<section>
					<h2 class="fb-display">Another namespace</h2>
					<p class="fb-muted">Adds a datastore with the same address, token, key ring and labels, for another namespace.</p>
					<div class="grid2">
						<label class="fb-field">Name&nbsp;*<input class="fb-input" bind:value={clone.name} required placeholder="{saved.name}-web" /></label>
						<label class="fb-field">Namespace&nbsp;*<input class="fb-input fb-input--mono" bind:value={clone.namespace} required placeholder="hosts/web-01" /></label>
					</div>
					<div><button type="submit" class="fb-btn">Add namespace</button></div>
				</section>
			</form>
		{/if}

		{#if can('targets:delete')}
			<section>
				<h2 class="fb-display">Danger zone</h2>
				<div class="fb-danger"><div class="fb-danger__row">
					<div><strong>Delete this datastore</strong><br /><small class="fb-muted">{jobs ? `Used by ${jobs} job${jobs === 1 ? '' : 's'}. Delete them or point them somewhere else first.` : 'Removes it, its token and the history of runs that wrote to it from FallBCK. Backups in PBS are kept.'}</small></div>
					<button type="button" class="fb-btn fb-btn--danger" disabled={jobs > 0} onclick={() => confirmDelete?.open()}>Delete datastore</button>
				</div></div>
			</section>
			<ConfirmDelete bind:this={confirmDelete} kind="datastore" name={saved.name} onconfirm={remove}>
				<p>This removes the datastore from FallBCK. It can't be undone.</p>
				<ul>
					<li>Backups in PBS are <strong>kept</strong>, and so is the key ring.</li>
					<li>The stored API token is gone. Remove it in PBS too if nothing else uses it.</li>
					<li>The history of runs that wrote here goes with it.</li>
				</ul>
			</ConfirmDelete>
		{/if}
	</div>
{/if}
