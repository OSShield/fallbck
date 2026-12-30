<script lang="ts">
	import type { ApiError } from './api';
	let { error, retry }: { error: ApiError; retry?: () => void } = $props();
</script>

<div class="fb-error-box" role="alert">
	<strong>{error.message}</strong>
	{#if error.status === 0 || error.status >= 500}<span class="fb-muted">Nothing was changed. Backups keep running.</span>{/if}
	{#if retry}<button type="button" class="fb-btn" onclick={retry}>Try again</button>{/if}
	{#if error.requestId}<small class="fb-muted fb-mono">Request {error.requestId}</small>{/if}
</div>
