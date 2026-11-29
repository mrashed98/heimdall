<script lang="ts" module>
 /** A row of `GET /api/v1/components`. */
 export type ComponentRow = {purl:string,version:string,licenses:string[],services:{id:number,name:string,realm:string}[],images:string[]};
</script>
<script lang="ts">
 import { licenseText } from './data-pages'; import { DataTable } from './ui';
 let { rows, label }: {rows:ComponentRow[], label:string} = $props();
</script>
<DataTable {label}><thead><tr><th>Package URL</th><th>Version</th><th>License</th><th>Services</th><th>Images</th></tr></thead><tbody>{#each rows as row}<tr><td class="mono">{row.purl}</td><td class="mono">{row.version}</td><td class:muted={!row.licenses.length}>{licenseText(row.licenses)}</td><td><ul>{#each row.services as s}<li><a href={'/services/'+s.id+location.search}>{s.name}</a> <span class="muted">· {s.realm}</span></li>{/each}</ul></td><td>{#if row.images.length}<ul>{#each row.images as image}<li class="mono">{image}</li>{/each}</ul>{:else}<span class="muted">—</span>{/if}</td></tr>{/each}</tbody></DataTable>
<style>ul{margin:0;padding:0;list-style:none;display:grid;gap:2px}.mono{font-family:var(--font-mono);overflow-wrap:anywhere;font-size:var(--text-sm)}.muted{color:var(--muted)}</style>
