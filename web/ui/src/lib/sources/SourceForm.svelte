<!-- Add or edit a tenant, git connection or remote: the fields differ, the rest is shared -->
<script lang="ts">
	import { goto } from '$app/navigation';
	import { api, ApiError, can } from '#lib/api.ts';
	import ConfirmDelete from '#lib/ConfirmDelete.svelte';
	import ErrorBox from '#lib/ErrorBox.svelte';
	import { labelText, parseLabels } from '#lib/format.ts';
	import { act, notify } from '#lib/live.svelte.ts';
	import { kinds } from '#lib/sources.ts';
	import GitFields from './Git.svelte';
	import { blank, fromRecord, remoteTestCommand, toPayload, type Git, type KindName, type Remote, type States, type Tenant } from './payload.ts';
	import RemoteFields from './Remote.svelte';
	import TenantFields from './Tenant.svelte';

	let { kindName, initial }: { kindName: KindName; initial?: object } = $props();
	// The page makes a new form for every item, so these never change
	// svelte-ignore state_referenced_locally
	const [key, kind] = [kindName, kinds[kindName]];
	const write = can(`${kind.perm}:write`);
	// svelte-ignore state_referenced_locally
	let saved = $state.raw<States[KindName]>(initial ? fromRecord(key, initial) : blank()[key]);
	// svelte-ignore state_referenced_locally
	let s = $state(structuredClone(saved));
	const dirty = $derived(JSON.stringify(s) !== JSON.stringify(saved));

	let labelsText = $state<string>();
	let busy = $state(false);
	let error = $state<ApiError>();
	let confirmDelete = $state<ConfirmDelete>();

	/** Starts over from what the server has now */
	function reset(record: object) {
		saved = fromRecord(key, record);
		s = structuredClone(saved);
		labelsText = undefined;
	}

	async function save(e: SubmitEvent) {
		e.preventDefault();
		[busy, error, result] = [true, undefined, undefined];
		try {
			const r = await api<{ id: string; name: string }>(s.id ? `${kind.api}/${s.id}` : kind.api, { method: s.id ? 'PUT' : 'POST', body: toPayload(key, $state.snapshot(s) as States[KindName]) });
			notify(`${r.name} ${s.id ? 'saved' : 'added'}`);
			// The answer to an update doesn't count the jobs
			if (s.id) reset({ ...r, jobs: s.jobs });
			else await goto(`/ui/sources/${key}/${r.id}`, { replace: true });
		} catch (err) {
			error = err instanceof ApiError ? err : new ApiError(String(err));
		} finally {
			busy = false;
		}
	}

	const remove = () =>
		act(async () => {
			await api(`${kind.api}/${s.id}`, { method: 'DELETE' });
			notify(`${saved.name} deleted`);
			await goto(`/ui/sources/${key}`);
		});

	interface Tested {
		ok: boolean;
		tested?: boolean;
		error?: string;
		message?: string;
		organization?: { display_name: string; domains?: string[] };
		instance?: { version?: string; username?: string; is_admin?: boolean; scopes?: string[]; token_expires?: string; warnings?: string[] };
	}
	let result = $state.raw<Tested>();
	let testing = $state(false);
	// Why there's nothing for the server to test, if so
	const untestable = $derived.by(() => {
		if (key === 'tenants' && (saved as Tenant).auth_method === 'agent') return 'The credential is on the agents. Test it there with fallbck-agent m365 profile test.';
		if (key !== 'git') return '';
		if ((saved as Git).provider === 'git') return 'Plain git has no API to test. The agent checks access when a job runs.';
		return (saved as Git).has_token ? '' : "The server has no token for this connection. The agent checks its own when a job runs.";
	});
	async function test() {
		[testing, result] = [true, undefined];
		result = await act(() => api<Tested>(`${kind.api}/${s.id}/test`, { method: 'POST' }));
		testing = false;
		// The server stored the expiry date it was told
		const at = result?.instance?.token_expires;
		if (at) reset({ ...saved, token_expires: at });
	}
	const outcome = $derived.by(() => {
		if (!result) return '';
		if (!result.ok) return result.error || 'The test failed';
		if (result.organization) return `Connected to ${result.organization.display_name}${result.organization.domains?.length ? ` (${result.organization.domains.join(', ')})` : ''}`;
		if (!result.tested) return result.message ?? 'Nothing to test';
		const i = result.instance ?? {};
		return [
			i.version ? `Connected to GitLab ${i.version}` : 'Connected',
			i.username && (i.username.startsWith('app ') ? `GitHub ${i.username}` : `token of ${i.username}${i.is_admin ? ' (administrator)' : ''}`),
			i.scopes?.length && `scopes ${i.scopes.join(', ')}`
		].filter(Boolean).join(' · ');
	});

	const command = $derived(key === 'remotes' && s.id ? remoteTestCommand(saved as Remote) : '');
	async function copy() {
		try {
			await navigator.clipboard.writeText(command);
			notify('Copied');
		} catch {
			notify("The browser didn't allow copying; select the text instead", { error: true });
		}
	}
</script>

<div class="head detail"><h1><a class="fb-link" href="/ui/sources/{key}">{kind.title}</a> / <strong>{saved.id ? saved.name : `Add ${kind.item}`}</strong></h1></div>

<form class="jobform" onsubmit={save} oninvalidcapture={(e) => (e.target as HTMLElement).closest('details')?.setAttribute('open', '')}>
	{#if saved.id && !write}<p class="fb-muted">You can look at this {kind.item}, but your role can't change it.</p>{/if}
	<fieldset class="fields" disabled={!write}>
		<section>
			<!-- The fields remember what's stored, so they start over after a save -->
			{#key saved}
				{#if key === 'tenants'}<TenantFields bind:s={s as Tenant} />
				{:else if key === 'git'}<GitFields bind:s={s as Git} />
				{:else}<RemoteFields bind:s={s as Remote} />{/if}
			{/key}
			<label class="fb-field">Labels
				<input class="fb-input fb-input--mono" placeholder="team=web env=prod"
					bind:value={() => labelsText ?? Object.entries(s.labels).map(labelText).join(' '), (v) => { labelsText = v; s.labels = parseLabels(v); }} />
				<span class="fb-field__hint">key=value, separated by spaces. They decide who can see and use this {kind.item}; you can only set labels inside your own access scope.</span>
			</label>
		</section>
	</fieldset>
	{#if error}<ErrorBox {error} />{/if}
	{#if write}
		<div class="foot">
			<a class="fb-btn" href="/ui/sources/{key}">{saved.id && !dirty ? 'Back' : 'Cancel'}</a>
			<button type="submit" class="fb-btn fb-btn--primary" disabled={busy || (!!saved.id && !dirty)}>{saved.id ? 'Save changes' : `Add ${kind.item}`}</button>
		</div>
	{/if}

	{#if saved.id && (write || command)}
		<section>
			<h2 class="fb-display">Test</h2>
			{#if command}
				<p class="fb-muted">The server never connects to remote storage, only agents do. Run this on the agent that will do the backup. Every run checks access too, before it reads anything.</p>
				<div class="fb-code">
					<div class="fb-code__bar"><span>shell</span><button type="button" class="fb-code__copy" onclick={copy}>Copy</button></div>
					<pre>{command}</pre>
				</div>
				{#if (saved as Remote).auth_method !== 'agent'}<p class="small">This makes a temporary profile, so enter the same credential as here. Remove it afterwards with <code>fallbck-agent remote profile delete --name test</code>.</p>{/if}
			{:else if untestable}
				<p class="fb-muted">{untestable}</p>
			{:else}
				<div class="row">
					<button type="button" class="fb-btn" onclick={test} disabled={testing || dirty}>{testing ? 'Testing…' : 'Test connection'}</button>
					<span class="fb-muted">{dirty ? 'Save your changes first.' : 'Signs in from the server with the stored credential.'}</span>
				</div>
				<div role="status">
					{#if result}
						<div class="fb-alert fb-alert--{result.ok ? 'success' : 'danger'}">
							<div class="grow">{outcome}{#each result.instance?.warnings ?? [] as w (w)}<br /><span class="warn">{w}</span>{/each}</div>
						</div>
					{/if}
				</div>
			{/if}
		</section>
	{/if}

	{#if saved.id && can(`${kind.perm}:delete`)}
		<section>
			<h2 class="fb-display">Danger zone</h2>
			<div class="fb-danger"><div class="fb-danger__row">
				<div><strong>Delete this {kind.item}</strong><br /><small class="fb-muted">{saved.jobs ? `Used by ${saved.jobs} job${saved.jobs === 1 ? '' : 's'}. Delete them or point them somewhere else first.` : 'Removes it and its stored credential from FallBCK. Snapshots in PBS are kept.'}</small></div>
				<button type="button" class="fb-btn fb-btn--danger" disabled={saved.jobs > 0} onclick={() => confirmDelete?.open()}>Delete {kind.item}</button>
			</div></div>
		</section>
	{/if}
</form>

{#if saved.id}
	<ConfirmDelete bind:this={confirmDelete} kind={kind.item} name={saved.name} onconfirm={remove}>
		<p>This removes the {kind.item} and its stored credential from FallBCK. No job uses it, and snapshots already in PBS are kept. It can't be undone.</p>
	</ConfirmDelete>
{/if}
