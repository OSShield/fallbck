<script lang="ts">
	import type { Block, Cell } from './details';
	import Status, { statusLabel } from './Status.svelte';
	let { blocks }: { blocks: Block[] } = $props();
</script>

{#snippet cell(c: Cell)}
	{#if typeof c === 'string'}{c}{:else if 'code' in c}<code>{c.code}</code>{:else if 'bad' in c}<span class="bad">{c.bad}</span>
	{:else}<span class="inline-icon"><Status status={c.status} />{statusLabel(c.status)}</span>{/if}
{/snippet}

{#each blocks as b, i (i)}
	<section class="fb-frame">
		<div class="fb-frame__head"><h2 class="fb-frame__title">{b.title}</h2></div>
		{#if b.note}<p class="pad">{b.note}</p>{/if}
		{#if b.facts}<dl class="facts">{#each b.facts as [k, v] (k)}<div><dt>{k}</dt><dd>{@render cell(v)}</dd></div>{/each}</dl>{/if}
		{#if b.chips}<div class="pad badges">{#each b.chips as c, n (n)}<code>{c}</code>{/each}</div>{/if}
		{#if b.list}<ul class="pad bullets">{#each b.list as l, n (n)}<li>{l}</li>{/each}</ul>{/if}
		{#if b.table}
			<div class="scroll">
				<table>
					<thead><tr>{#each b.table.head as h (h)}<th>{h}</th>{/each}</tr></thead>
					<tbody>{#each b.table.rows as row, r (r)}<tr>{#each row as c, n (n)}<td>{@render cell(c)}</td>{/each}</tr>{/each}</tbody>
				</table>
			</div>
		{/if}
		{#if b.code}<div class="fb-code"><pre>{b.code}</pre></div>{/if}
	</section>
{/each}
