<script module lang="ts">
	// state: [class, label, mark inside the circle, circle dashes]
	const states: Record<string, [string, string, string, string?]> = {
		completed: ['ok', 'Succeeded', 'M8 12l3 3 5-6'],
		failed: ['fail', 'Failed', 'M9 9l6 6M15 9l-6 6'],
		partial: ['warn', 'Partial', 'M8 12h8'],
		running: ['running', 'Running', '', '14 6'],
		cancelling: ['running', 'Cancelling', '', '14 6'],
		pending: ['idle', 'Waiting', '', '3 3'],
		cancelled: ['idle', 'Cancelled', 'M6 18L18 6'],
		skipped: ['idle', 'Skipped', 'M8 12h8'],
		stale: ['warn', 'Stale', 'M8 12h8'],
		never: ['idle', 'Never ran', '', '3 3'],
		disabled: ['idle', 'Disabled', 'M6 18L18 6'],
		online: ['ok', 'Online', 'M12 11a1 1 0 1 0 0 2a1 1 0 1 0 0-2'],
		offline: ['fail', 'Offline', '', '3 3'],
		warning: ['warn', 'Warning', 'M12 8v5M12 16h.01']
	};
	export const statusLabel = (s: string) => states[s]?.[1] ?? s;
	export const statusClass = (s: string) => 'is-' + (states[s]?.[0] ?? 'idle');
</script>

<script lang="ts">
	let { status, size = 16 }: { status: string; size?: number } = $props();
	const [cls, label, mark, dash] = $derived(states[status] ?? ['idle', status, '', '3 3']);
</script>

<svg class="fb-status fb-status--{cls}" style:width="{size}px" style:height="{size}px" viewBox="0 0 24 24" role="img" aria-label={label}>
	<circle cx="12" cy="12" r="9" stroke-dasharray={dash} />
	<path d={mark} />
</svg>
