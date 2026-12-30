<!-- Add or edit a key ring, and export, rotate and import its keys -->
<script module lang="ts">
	export interface Ring {
		id: string;
		name: string;
		active_key_id?: string;
		master_public_key?: string;
		key_fingerprint?: string;
		key_created_at?: string;
		target_count: number;
		targets: string[];
		labels: Record<string, string> | null;
		/** Newest first; only when a single ring is loaded */
		keys?: { id: string; fingerprint: string; created_at: string; retired_at?: string; created_by?: string }[];
	}
</script>

<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { api, ApiError, can, download } from '#lib/api.ts';
	import ConfirmDelete from '#lib/ConfirmDelete.svelte';
	import ErrorBox from '#lib/ErrorBox.svelte';
	import { dateTime } from '#lib/format.ts';
	import Icon from '#lib/Icon.svelte';
	import LabelsField from '#lib/LabelsField.svelte';
	import { act, notify } from '#lib/live.svelte.ts';
	import { shortKey } from './payload.ts';

	let { initial }: { initial?: Ring } = $props();
	const write = can('keyrings:write');
	const start = (r?: Ring) => ({ name: r?.name ?? '', master_public_key: r?.master_public_key ?? '', labels: r?.labels ?? {} });
	// svelte-ignore state_referenced_locally
	let ring = $state.raw(initial);
	// svelte-ignore state_referenced_locally
	let s = $state(start(ring));
	const dirty = $derived(JSON.stringify(s) !== JSON.stringify(start(ring)));
	const users = $derived(ring?.target_count ?? 0);
	const datastores = $derived(`${users} datastore${users === 1 ? '' : 's'}`);
	let busy = $state(false);
	let error = $state<ApiError>();

	/** A key without a copy anywhere else, until it's exported here */
	let unexported = $state(page.url.searchParams.has('new'));

	async function save(e: SubmitEvent) {
		e.preventDefault();
		[busy, error] = [true, undefined];
		try {
			const r = await api<Ring>(ring ? `/keyrings/${ring.id}` : '/keyrings', { method: ring ? 'PUT' : 'POST', body: $state.snapshot(s) });
			notify(`${r.name} ${ring ? 'saved' : 'added'}`);
			if (!ring) await goto(`/ui/settings/keyrings/${r.id}?new=1`, { replace: true });
			else {
				ring = r;
				s = start(r);
			}
		} catch (err) {
			error = err instanceof ApiError ? err : new ApiError(String(err));
		} finally {
			busy = false;
		}
	}

	let passphrase = $state('');
	let keyId = $state('');
	const active = $derived(ring?.active_key_id ?? '');
	const exportKey = async (e: SubmitEvent) => {
		e.preventDefault();
		busy = true;
		await act(async () => {
			await download(`/keyrings/${ring!.id}/export`, { method: 'POST', body: { passphrase, key_id: keyId || undefined } });
			passphrase = '';
			if (!keyId || keyId === active) unexported = false;
			notify('Key file downloaded. Keep it and its passphrase away from this server.');
		});
		busy = false;
	};

	/** The active key changed: only the keys, so unsaved edits above stay */
	const newKey = (r: Ring) => {
		ring = { ...ring!, active_key_id: r.active_key_id, key_fingerprint: r.key_fingerprint, key_created_at: r.key_created_at, keys: r.keys };
		keyId = '';
	};
	const rotate = () =>
		confirm(`Make a new key for ${ring!.name}? ${datastores} will switch to it, and new backups won't deduplicate against the old ones. The old key is kept for those.`) &&
		act(async () => {
			newKey(await api<Ring>(`/keyrings/${ring!.id}/rotate`, { method: 'POST' }));
			unexported = true;
			notify('New key in use. Export it now.');
		});

	let files = $state<FileList>();
	let importPass = $state('');
	const importKey = (e: SubmitEvent) => {
		e.preventDefault();
		const form = e.currentTarget as HTMLFormElement;
		if (!confirm(`Use this key for ${ring!.name}? ${datastores} will switch to it. The current key is kept for the backups written with it.`)) return;
		return act(async () => {
			const r = await api<Ring>(`/keyrings/${ring!.id}/import`, { method: 'POST', body: { keyfile: await files![0].text(), passphrase: importPass } });
			newKey(r);
			form.reset();
			importPass = '';
			unexported = false;
			notify(`Key ${shortKey(r.key_fingerprint)}… is now in use`);
		});
	};

	let confirmDelete = $state<ConfirmDelete>();
	/** Runs written with the ring's keys: the server wants to be told twice then */
	let runs = $state(0);
	const remove = () =>
		act(async () => {
			try {
				await api(`/keyrings/${ring!.id}${runs ? '?force=true' : ''}`, { method: 'DELETE' });
			} catch (e) {
				if (e instanceof ApiError && e.data?.runs) {
					runs = e.data.runs;
					return;
				}
				throw e;
			}
			notify(`${ring!.name} deleted`);
			await goto('/ui/settings/keyrings');
		});
</script>

<div class="head detail"><h1><a class="fb-link" href="/ui/settings/keyrings">Key rings</a> / <strong>{ring?.name ?? 'Add key ring'}</strong></h1></div>

{#if ring && unexported}
	<div class="fb-alert fb-alert--danger" role="status">
		<span class="fb-alert__icon"><Icon name="warning" size={18} /></span>
		<div class="grow"><strong>Export this key now</strong><br />Without the key file, or this server's database and its master key, backups made with it can't be restored by anyone.{#if !can('keyrings:export')}{' '}Your role can't export keys, so ask someone who can.{/if}</div>
	</div>
{/if}

<div class="jobform">
	{#if ring && can('keyrings:export')}
		<form onsubmit={exportKey}>
			<section>
				<h2 class="fb-display">Export key file</h2>
				<p class="fb-muted">A key file for proxmox-backup-client, protected with a passphrase. You need both to restore without this server, so keep them somewhere else.</p>
				<div class="grid2">
					<label class="fb-field">Key
						<select class="fb-select" bind:value={keyId}>
							<option value="">Active key</option>
							{#each (ring.keys ?? []).filter((k) => k.id !== active) as k (k.id)}<option value={k.id}>{shortKey(k.fingerprint)}… from {dateTime(k.created_at)}</option>{/each}
						</select>
					</label>
					<label class="fb-field">Passphrase&nbsp;*<input class="fb-input" type="password" autocomplete="new-password" minlength="12" required bind:value={passphrase} /><span class="fb-field__hint">At least 12 characters.</span></label>
				</div>
				<div><button type="submit" class="fb-btn" class:fb-btn--primary={unexported} disabled={busy}>Export key file</button></div>
			</section>
		</form>
	{/if}

	<form onsubmit={save}>
		<section>
			{#if ring}<h2 class="fb-display">Settings</h2>{/if}
			<fieldset class="fields" disabled={!write}>
				<label class="fb-field">Name&nbsp;*<input class="fb-input" bind:value={s.name} required placeholder="production" /></label>
				<label class="fb-field">Recovery key<textarea class="fb-input fb-input--mono" rows="4" bind:value={s.master_public_key} placeholder="-----BEGIN PUBLIC KEY-----"></textarea>
					<span class="fb-field__hint">Optional: an RSA master public key (PEM). Every new backup then carries the encryption key wrapped with it, so its private key can recover the data if the key file is lost.</span></label>
				{#key ring}<LabelsField bind:value={s.labels} hint="They decide who can see and use this key ring; you can only set labels inside your own access scope." />{/key}
			</fieldset>
			{#if error}<ErrorBox {error} />{/if}
			{#if write}
				<div class="foot">
					<a class="fb-btn" href="/ui/settings/keyrings">{ring && !dirty ? 'Back' : 'Cancel'}</a>
					<button type="submit" class="fb-btn fb-btn--primary" disabled={busy || (!!ring && !dirty)}>{ring ? 'Save changes' : 'Add key ring'}</button>
				</div>
			{/if}
		</section>
	</form>

	{#if ring}
		<section>
			<h2 class="fb-display">Keys</h2>
			<p class="fb-muted">Used by {ring.targets.join(', ') || 'no datastores'}{users > ring.targets.length ? ` and ${users - ring.targets.length} you can't see` : ''}. Old keys are kept for the backups written with them.</p>
			<div class="fb-frame scroll">
				<table>
					<thead><tr><th>Fingerprint</th><th>Created</th><th>State</th></tr></thead>
					<tbody>
						{#each ring.keys ?? [] as k (k.id)}
							<tr><td><code>{k.fingerprint}</code></td><td>{dateTime(k.created_at)}{#if k.created_by}<br /><small>{k.created_by}</small>{/if}</td><td>{k.id === active ? 'Active' : k.retired_at ? `Retired ${dateTime(k.retired_at)}` : 'Not in use'}</td></tr>
						{/each}
					</tbody>
				</table>
			</div>
			{#if write}
				<div><button type="button" class="fb-btn" onclick={rotate}>Rotate key</button></div>
				<details class="advanced">
					<summary>Import a key</summary>
					<form onsubmit={importKey}>
						<section>
							<p class="fb-muted">Uses a key from another ring or from proxmox-backup-client for new backups.</p>
							<div class="grid2">
								<label class="fb-field">Key file&nbsp;*<input type="file" accept=".json,application/json" required bind:files /></label>
								<label class="fb-field">Its passphrase<input class="fb-input" type="password" autocomplete="off" bind:value={importPass} /><span class="fb-field__hint">Blank if the file has none.</span></label>
							</div>
							<div><button type="submit" class="fb-btn">Import key</button></div>
						</section>
					</form>
				</details>
			{/if}
		</section>

		{#if can('keyrings:delete')}
			<section>
				<h2 class="fb-display">Danger zone</h2>
				{#if runs}<p class="bad" role="alert">{runs} run{runs === 1 ? ' was' : 's were'} written with this ring's keys, and nobody can read those backups without them. Export every key above before you delete the ring.</p>{/if}
				<div class="fb-danger"><div class="fb-danger__row">
					<div><strong>Delete this key ring</strong><br /><small class="fb-muted">{users ? `Used by ${datastores}. Switch to another ring there first.` : 'Deletes its keys too. Backups written with them can only be read with an exported key file.'}</small></div>
					<button type="button" class="fb-btn fb-btn--danger" disabled={users > 0} onclick={() => confirmDelete?.open()}>{runs ? 'Delete it anyway' : 'Delete key ring'}</button>
				</div></div>
			</section>
			<ConfirmDelete bind:this={confirmDelete} kind="key ring" name={ring.name} onconfirm={remove}>
				<p>This deletes the ring and every key on it. It can't be undone.</p>
				{#if runs}<p class="bad"><strong>{runs} run{runs === 1 ? '' : 's'} can't be restored without an exported key file.</strong></p>{/if}
			</ConfirmDelete>
		{/if}
	{/if}
</div>
