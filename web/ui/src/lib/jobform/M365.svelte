<script lang="ts">
	import { can } from '#lib/api.ts';
	import { Live } from '#lib/live.svelte.ts';
	import Loading from '#lib/Loading.svelte';
	import Check from './Check.svelte';
	import Lines from './Lines.svelte';
	import type { JobState } from './payload.ts';
	let { job = $bindable() }: { job: JobState } = $props();
	const c = $derived(job.m365_config);
	// The select keeps the stored choice only once its options exist
	const tenants = new Live<{ id: string; name: string; tenant_id: string; auth_method: string }[]>(() => '/m365/tenants', ['tenant']);
	const tenant = $derived(tenants.data?.find((t) => t.id === c.tenant_id));
	const agentAuth = $derived(tenant?.auth_method === 'agent');
	const workloads = [['mailboxes', 'Mailboxes', 'Mail, calendars, contacts and tasks'], ['onedrive', 'OneDrive', ''], ['sites', 'SharePoint sites', ''], ['teams', 'Teams', 'Channel messages and files'], ['entra', 'Entra ID', 'The directory']] as const;
</script>

<Loading of={tenants}>
	{#snippet children()}
		<label class="fb-field">Tenant&nbsp;*
			<select class="fb-select" bind:value={c.tenant_id} required>
				<option value="">Choose a tenant</option>
				{#each tenants.data ?? [] as t (t.id)}<option value={t.id}>{t.name} ({t.tenant_id})</option>{/each}
			</select>
			{#if tenants.data?.length === 0}<span class="fb-field__hint">No tenants yet. {#if can('tenants:write')}<a class="fb-link" href="/ui/sources/tenants/new">Add one</a> first.{/if}</span>{/if}
		</label>
		{#if agentAuth}
			<label class="fb-field">Credential profile on the agent&nbsp;*<input class="fb-input" bind:value={c.profile} required placeholder="contoso" /><span class="fb-field__hint">This tenant keeps its credential on the agents.</span></label>
		{/if}
		<fieldset class="group">
			<legend>What to back up</legend>
			{#each workloads as [key, label, desc] (key)}<Check bind:checked={c.workloads[key]} {label} {desc} />{/each}
		</fieldset>
		<div class="grid2">
			<Lines bind:value={c.users.include} label="Users to include" placeholder="*@contoso.com" hint="UPN patterns. Blank: every licensed user." />
			<Lines bind:value={c.users.exclude} label="Users to exclude" placeholder="svc-*@contoso.com" />
		</div>
		<p class="fb-field__hint">Every user, site and team gets its own snapshot group. Use a datastore namespace that only this tenant writes to. After the first run only changed items are fetched.</p>
		<details class="advanced">
			<summary>Advanced</summary>
			<Lines bind:value={c.users.groups} label="Only members of these groups" placeholder="Backup users" hint="Group names or object IDs." />
			<Check bind:checked={c.users.shared} label="Include shared mailboxes" desc="Accounts with a mailbox but no licence." />
			<Check bind:checked={c.users.unlicensed} label="Include every unlicensed account" />
			<div class="grid2">
				<Lines bind:value={c.sites.include} label="Sites to include" placeholder="contoso.sharepoint.com/sites/*" />
				<Lines bind:value={c.sites.exclude} label="Sites to exclude" placeholder="*/sites/archive-*" />
				<Lines bind:value={c.teams.include} label="Teams to include" hint="Name patterns." />
				<Lines bind:value={c.teams.exclude} label="Teams to exclude" />
				<Lines bind:value={c.mail_folder_excludes} label="Mail folders left out" rows={3} />
				<Lines bind:value={c.exclude_types} label="Item classes left out" rows={3} placeholder={'IPM.Appointment\nIPM.Contact'} />
			</div>
			<Lines bind:value={c.exclude_paths} label="File exclude patterns" placeholder={'/Recordings/**\n*.tmp'} hint="proxmox-backup-client syntax, against drive paths." />
			<div class="grid3">
				<label class="fb-field">Users, sites and teams in parallel<input class="fb-input" type="number" min="1" max="32" bind:value={() => c.concurrency || null, (v) => (c.concurrency = Number(v) || 0)} placeholder="4" /></label>
				<label class="fb-field">Snapshot group prefix<input class="fb-input fb-input--mono" bind:value={c.backup_id} placeholder="m365-{tenant?.name ?? 'tenant'}" /></label>
				{#if !agentAuth}
					<label class="fb-field">Credential profile on the agent<input class="fb-input" bind:value={c.profile} placeholder="contoso" /><span class="fb-field__hint">Uses a secret kept on the agent instead of the tenant's.</span></label>
				{/if}
			</div>
		</details>
	{/snippet}
</Loading>
