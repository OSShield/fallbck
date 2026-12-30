<script lang="ts">
	import Check from './Check.svelte';
	import Lines from './Lines.svelte';
	import type { JobState } from './payload.ts';
	let { job = $bindable() }: { job: JobState } = $props();
	const c = $derived(job.docker_config);
</script>

<p class="fb-muted">Always included: every container, network and volume definition, the compose files they came from, <code>daemon.json</code>, image references and a restore script. Every named volume is archived file by file. Label a container or volume <code>fallbck.io/skip=true</code> to leave it out.</p>
<div class="grid2">
	<label class="fb-field">Images
		<select class="fb-select" bind:value={c.images}>
			<option value="refs">References only (restore pulls them)</option>
			<option value="local">Also save locally built images</option>
			<option value="all">Save every image in use (large)</option>
		</select>
	</label>
	<Lines bind:value={c.pause_containers} label="Pause while copying their volumes" placeholder={'postgres\napp-db-*'} hint="Container name patterns. Or label them fallbck.io/pause=true." />
</div>
<Lines bind:value={c.host_paths} label="Host paths" placeholder={'/opt/compose\n/srv/app/data'} hint="Optional. Compose directories and bind-mounted data, archived file by file. Bind mounts aren't backed up otherwise." />
<details class="advanced">
	<summary>Advanced</summary>
	<div class="grid2">
		<Lines bind:value={c.exclude_containers} label="Exclude containers" placeholder={'buildkit*\ntest-*'} hint="Name patterns." />
		<Lines bind:value={c.exclude_volumes} label="Exclude volumes" placeholder={'*_cache\nbuildx_*'} hint="Name patterns." />
	</div>
	<Lines bind:value={c.exclude_paths} label="Exclude patterns" placeholder={'/vol-*/cache\n*.tmp'} hint="proxmox-backup-client syntax, matched against archive paths such as /vol-data/cache." />
	<Check bind:checked={c.include_unused_volumes} label="Include volumes no container mounts" />
	<Check bind:checked={c.include_stopped} label="Include stopped containers' definitions" />
	<label class="fb-field">Backup group<input class="fb-input fb-input--mono" bind:value={job.backup_id} pattern={'[A-Za-z0-9_][A-Za-z0-9._-]*'} placeholder="Default: the agent's ID, plus -docker" /><span class="fb-field__hint">Changing it starts a new snapshot chain.</span></label>
</details>
