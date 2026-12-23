<script lang="ts">
	import Check from './Check.svelte';
	import Lines from './Lines.svelte';
	import type { JobState } from './payload.ts';
	let { job = $bindable() }: { job: JobState } = $props();
	const c = $derived(job.pve_config);
</script>

<p class="fb-muted">Always included: <code>/etc</code> with a consistent copy of <code>/etc/pve</code>, package lists, storage, network and disk definitions, guest configurations, and a restore script for a fresh install. Guest disks aren't; use vzdump to PBS for those.</p>
<Lines bind:value={c.data_paths} label="Data paths" placeholder={'/var/lib/vz\n/mnt/pve/nfs-data'} hint="Optional. Mounted data storages, archived file by file." />
<Check bind:checked={c.include_root_home} label="Include /root" desc="Dotfiles, scripts and SSH keys of the root account." />
<details class="advanced">
	<summary>Advanced</summary>
	<Lines bind:value={c.exclude_paths} label="Exclude patterns" placeholder="/vz/template/cache" hint="proxmox-backup-client syntax, matched against archive paths." />
	<Check bind:checked={c.include_guest_images} label="Keep guest disk images found under the data paths" desc="images/, private/ and subvol-*. Off by default because vzdump covers them." />
	<label class="fb-field">Backup group<input class="fb-input fb-input--mono" bind:value={job.backup_id} pattern={'[A-Za-z0-9_][A-Za-z0-9._-]*'} placeholder="Default: the agent's ID, plus -pve" /><span class="fb-field__hint">Changing it starts a new snapshot chain.</span></label>
</details>
