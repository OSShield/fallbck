<script lang="ts">
	import { page } from '$app/state';
	import { ApiError } from '#lib/api.ts';
	import ErrorBox from '#lib/ErrorBox.svelte';
</script>

<main class="page"><ErrorBox error={new ApiError(page.error?.message ?? 'Something went wrong', page.status)} retry={() => location.reload()} /></main>
