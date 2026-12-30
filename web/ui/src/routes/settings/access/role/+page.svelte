<!-- ?name= edits a role, ?from= starts a new one as a copy. In the query, since a role may be called anything -->
<script lang="ts">
	import { page } from '$app/state';
	import RoleForm from '#lib/settings/RoleForm.svelte';
</script>

{#key page.url.search}<RoleForm name={page.url.searchParams.get('name') ?? ''} from={page.url.searchParams.get('from') ?? ''} />{/key}
