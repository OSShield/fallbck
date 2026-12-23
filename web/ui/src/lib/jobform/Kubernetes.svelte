<script lang="ts">
	import Check from './Check.svelte';
	import Lines from './Lines.svelte';
	import { fromPairs, pairs, type JobState } from './payload.ts';
	let { job = $bindable() }: { job: JobState } = $props();
	const k = $derived(job.k8s_config);
	const v = $derived(job.k8s_config.volumes);
	let filtering = $state<boolean>();
</script>

<p class="fb-muted">The agent runs in the cluster and uses its own service account.</p>
<Check label="Only back up some namespaces" desc="Leave unticked to back up every namespace the agent can read."
	bind:checked={() => filtering ?? k.namespaces.include.length + k.namespaces.exclude.length > 0, (on) => { filtering = on; if (!on) k.namespaces = { include: [], exclude: [] }; }}>
	<div class="grid2">
		<Lines bind:value={k.namespaces.include} label="Include namespaces" placeholder={'app-*\nshared'} hint="Globs, one per line." />
		<Lines bind:value={k.namespaces.exclude} label="Exclude namespaces" placeholder="kube-system" />
	</div>
</Check>
<Check label="Include persistent volume data" desc="Manifests are always included. Volume data is copied through a snapshot when the storage class supports it."
	bind:checked={() => v.mode !== 'none', (on) => (v.mode = on ? 'all' : 'none')} />
<Check bind:checked={k.resources.include_secrets} label="Include Secrets" desc="Recommended for disaster recovery. They're stored in PBS like everything else." />

<details class="advanced">
	<summary>Advanced</summary>
	<div class="grid2">
		<label class="fb-field">Label selector<input class="fb-input fb-input--mono" bind:value={k.label_selector} placeholder="team=web,env in (prod)" /><span class="fb-field__hint">Applies to every resource type.</span></label>
		<Lines bind:value={k.resources.exclude_extra} label="Extra resource excludes" placeholder={'cert-manager.io/*\napps/replicasets'} hint="group/resource, one per line." />
	</div>
	{#if v.mode !== 'none'}
		<h3>Volumes</h3>
		<div class="grid2">
			<label class="fb-field">Which PVCs
				<select class="fb-select" bind:value={v.mode}>
					<option value="all">All PVCs that pass the filters</option>
					<option value="labeled">Only PVCs matching a label selector</option>
				</select>
			</label>
			{#if v.mode === 'labeled'}
				<label class="fb-field">PVC label selector<input class="fb-input fb-input--mono" bind:value={v.label_selector} placeholder="backup=true" /></label>
			{/if}
			<label class="fb-field">Skip PVCs matching<input class="fb-input fb-input--mono" bind:value={v.skip_label_selector} placeholder="fallbck.io/skip-backup=true" /></label>
			<label class="fb-field">Parallel volume uploads<input class="fb-input" type="number" min="1" max="8" bind:value={v.parallelism} /></label>
			<Lines bind:value={v.namespaces.include} label="Volume namespaces to include" placeholder="app-*" hint="Blank: the same as for resources." />
			<Lines bind:value={v.namespaces.exclude} label="Volume namespaces to exclude" hint="Used only when either volume namespace field is set." />
			<Lines bind:value={v.storage_classes} label="Storage classes to include" hint="Blank: all." />
			<Lines bind:value={v.exclude_storage_classes} label="Storage classes to exclude" />
			<Lines bind:value={() => pairs(v.snapshot_class_overrides), (l) => (v.snapshot_class_overrides = fromPairs(l))} label="Snapshot class overrides" placeholder="ceph-rbd=ceph-rbd-snap" hint="storageclass=snapshotclass, one per line." />
			<div class="grid2 tight">
				<label class="fb-field">Snapshot timeout<input class="fb-input fb-input--mono" bind:value={v.snapshot_timeout} placeholder="10m" /></label>
				<label class="fb-field">Per-volume timeout<input class="fb-input fb-input--mono" bind:value={v.volume_timeout} placeholder="2h" /></label>
			</div>
		</div>
		<Check bind:checked={v.allow_live_fallback} label="Read volumes without snapshot support live" desc="Mounts them read-only while the app runs, so the copy is crash-consistent." />
		<Check bind:checked={v.continue_on_error} label="Keep going when a volume fails" desc="Failed volumes are listed on the run." />
	{/if}
</details>
