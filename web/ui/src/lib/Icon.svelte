<script module lang="ts">
	const ring = 'M3 12a9 9 0 1 0 18 0a9 9 0 1 0-18 0';
	const icons = {
		overview: 'M3 12l9-8 9 8M5 10v10h5v-6h4v6h5V10',
		agents: 'M5 4h14a2 2 0 0 1 2 2v3a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2zM5 13h14a2 2 0 0 1 2 2v3a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-3a2 2 0 0 1 2-2zM7 7.5h.01M7 16.5h.01',
		sources: 'M12 3l9 5-9 5-9-5zM3 13l9 5 9-5',
		jobs: 'M5 5h14a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2zM8 3v4M16 3v4M3 11h18',
		runs: ring + 'M12 7v5l3 3',
		settings: 'M4 6h10M18 6h2M14 4v4M4 12h2M10 12h10M6 10v4M4 18h8M16 18h4M12 16v4',
		search: 'M4 11a7 7 0 1 0 14 0a7 7 0 1 0-14 0M20 20l-3.5-3.5',
		plus: 'M12 5v14M5 12h14',
		down: 'M6 9l6 6 6-6',
		right: 'M9 6l6 6-6 6',
		left: 'M15 6l-6 6 6 6',
		close: 'M6 6l12 12M18 6L6 18',
		more: 'M5 12h.01M12 12h.01M19 12h.01',
		menu: 'M4 6h16M4 12h16M4 18h16',
		agent: 'M4 4h16v12H4zM8 20h8M12 16v4',
		datastore: 'M4 6a8 3 0 1 0 16 0a8 3 0 1 0-16 0M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3',
		manual: 'M8 12V6a1.5 1.5 0 0 1 3 0v5V4.5a1.5 1.5 0 0 1 3 0V11V6a1.5 1.5 0 0 1 3 0v8a6 6 0 0 1-6 6c-3 0-4.500-1.500-6.500-5.500a1.500 1.500 0 0 1 2.500-1.500z',
		play: 'M7 5l12 7-12 7z',
		check: 'M5 12l5 5 9-10',
		warning: 'M12 3l10 18H2zM12 10v5M12 18h.01',
		ok: ring + 'M8 12l3 3 5-6',
		fail: ring + 'M9 9l6 6M15 9l-6 6'
	};
	export type IconName = keyof typeof icons;
</script>

<script lang="ts">
	let { name, size = 16 }: { name: IconName; size?: number } = $props();
</script>

<svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
	<path d={icons[name]} />
</svg>
