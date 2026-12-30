<script lang="ts">
	import { goto } from '$app/navigation';
	import { api, ApiError } from '#lib/api.ts';
	import ConfirmDelete from '#lib/ConfirmDelete.svelte';
	import ErrorBox from '#lib/ErrorBox.svelte';
	import { act, notify } from '#lib/live.svelte.ts';

	interface Role { name: string; description: string; permissions: string[]; builtin: boolean; bindings: number }
	let { name, from }: { name: string; from: string } = $props();
	const areas: Record<string, string> = {
		agents: 'Agents', jobs: 'Jobs and runs', targets: 'Datastores', keyrings: 'Key rings', tenants: 'Microsoft 365 tenants', connections: 'Git connections',
		remotes: 'Remote storage', apikeys: 'API keys', rbac: 'Users and roles', audit: 'Audit log', temporal: 'Temporal'
	};
	let catalog = $state.raw<{ groups: { resource: string; permissions: string[] }[]; global_only: string[] }>();
	let role = $state.raw<Role>();
	const s = $state({ name: '', description: '', permissions: [] as string[] });
	let error = $state<ApiError>();
	let busy = $state(false);
	let confirmDelete = $state<ConfirmDelete>();

	async function load() {
		error = undefined;
		try {
			const [c, all] = await Promise.all([api<NonNullable<typeof catalog>>('/rbac/permissions'), api<Role[]>('/rbac/roles')]);
			const r = all.find((x) => x.name === (name || from));
			if ((name || from) && !r) throw new ApiError('Role not found', 404);
			if (r) Object.assign(s, { name: name ? r.name : `${r.name}-copy`, description: r.description, permissions: [...r.permissions] });
			if (name) role = r;
			catalog = c;
		} catch (e) {
			error = e as ApiError;
		}
	}
	load();

	async function save(e: SubmitEvent) {
		e.preventDefault();
		[busy, error] = [true, undefined];
		try {
			await api(role ? `/rbac/roles/${encodeURIComponent(role.name)}` : '/rbac/roles', { method: role ? 'PUT' : 'POST', body: $state.snapshot(s) });
			notify(`${s.name} saved`);
			await goto('/ui/settings/access');
		} catch (err) {
			error = err as ApiError;
		}
		busy = false;
	}
	const remove = () =>
		act(async () => {
			await api(`/rbac/roles/${encodeURIComponent(role!.name)}`, { method: 'DELETE' });
			notify(`${role!.name} deleted`);
			await goto('/ui/settings/access');
		});
</script>

<svelte:head><title>{name || 'New role'} | FallBCK</title></svelte:head>
<div class="head detail">
	<h1><a class="fb-link" href="/ui/settings/access">Users and roles</a> / <strong>{name || 'New role'}</strong></h1>
	{#if role}<div class="actions"><a class="fb-btn" href="/ui/settings/access/role?from={encodeURIComponent(role.name)}">Copy to a new role</a></div>{/if}
</div>
{#if catalog}
	<form class="jobform" onsubmit={save}>
		{#if role?.builtin}<p class="fb-muted">This role is built in and can't be changed. Copy it to make your own.</p>{/if}
		<fieldset class="fields" disabled={role?.builtin}>
			<section>
				<div class="grid2">
					<label class="fb-field">Name&nbsp;*<input class="fb-input" bind:value={s.name} required disabled={!!role} pattern={'[a-z0-9][a-z0-9._\\-]{0,62}'} title="Lowercase letters, digits, '.', '_' or '-'" placeholder="backup-operator" />
						<span class="fb-field__hint">{role ? "Can't be changed." : "Lowercase letters, digits, '.', '_' and '-'."}</span></label>
					<label class="fb-field">Description<input class="fb-input" bind:value={s.description} /></label>
				</div>
			</section>
			<section>
				<h2 class="fb-display">Permissions</h2>
				<div class="grid3">
					{#each catalog.groups as g (g.resource)}
						<fieldset class="group"><legend>{areas[g.resource] ?? g.resource}</legend>
							{#each g.permissions as p (p)}
								<label class="fb-check"><input type="checkbox" value={p} bind:group={s.permissions} /><span>{p.split(':')[1]}{#if catalog.global_only.includes(p)}<span class="fb-check__desc">Can't be limited by labels</span>{/if}</span></label>
							{/each}
						</fieldset>
					{/each}
				</div>
			</section>
		</fieldset>
		{#if error}<ErrorBox {error} />{/if}
		<div class="foot">
			<a class="fb-btn" href="/ui/settings/access">{role?.builtin ? 'Back' : 'Cancel'}</a>
			{#if !role?.builtin}<button type="submit" class="fb-btn fb-btn--primary" disabled={busy}>{role ? 'Save changes' : 'Add role'}</button>{/if}
		</div>
		{#if role && !role.builtin}
			<section>
				<h2 class="fb-display">Danger zone</h2>
				<div class="fb-danger"><div class="fb-danger__row">
					<div><strong>Delete this role</strong><br /><small class="fb-muted">{role.bindings ? `Still given out ${role.bindings} time${role.bindings === 1 ? '' : 's'}. Remove that access first.` : 'Nobody has it.'}</small></div>
					<button type="button" class="fb-btn fb-btn--danger" disabled={role.bindings > 0} onclick={() => confirmDelete?.open()}>Delete role</button>
				</div></div>
			</section>
		{/if}
	</form>
	{#if role}<ConfirmDelete bind:this={confirmDelete} kind="role" name={role.name} onconfirm={remove}><p>This can't be undone.</p></ConfirmDelete>{/if}
{:else if error}<ErrorBox {error} retry={load} />{/if}
