<script lang="ts">
	import Check from './Check.svelte';
	import Lines from './Lines.svelte';
	import type { JobState } from './payload.ts';
	let { job = $bindable() }: { job: JobState } = $props();
	let excluding = $state<boolean>();
</script>

<Lines bind:value={job.backup_paths} label="Paths" required rows={3} placeholder={'/etc\n/srv/data'} hint="One per line. On Windows, a VSS snapshot is taken first." />
<Check label="Exclude paths or patterns" desc="Caches, temp files and the like."
	bind:checked={() => excluding ?? job.exclude_paths.length > 0, (v) => { excluding = v; if (!v) job.exclude_paths = []; }}>
	<Lines bind:value={job.exclude_paths} label="Exclude" placeholder={'*.tmp\n/var/cache\nnode_modules'} hint="One pattern per line, proxmox-backup-client syntax." />
</Check>
<details class="advanced">
	<summary>Advanced</summary>
	<Check bind:checked={job.one_file_system} label="Stay on one filesystem"
		desc="Leaves out other filesystems mounted below these paths: NFS shares, data disks, bind mounts and Btrfs subvolumes. Linux agents only. /proc, /sys, /dev and other kernel filesystems are always left out." />
</details>
