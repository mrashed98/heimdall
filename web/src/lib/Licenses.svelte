<script lang="ts">
 import { api, ApiError } from './api'; import ComponentTable, { type ComponentRow } from './ComponentTable.svelte'; import { licenseComponentsUrl, licensesUrl, UNKNOWN_LICENSE } from './data-pages';
 import { DataTable, EmptyState, ErrorState, Pagination, Panel, Skeleton } from './ui';
 let {realms}:{realms:string[]}=$props(); type Row={license:string,components:number,services:number};
 let rows=$state<Row[]>([]),offset=$state(0),loading=$state(true),failed=$state(false),revision=$state(0);
 let selected=$state<string|null>(null),parts=$state<ComponentRow[]>([]),partsOffset=$state(0),partsLoading=$state(false),partsFailed=$state(''),partsRevision=$state(0);
 $effect(()=>{realms.join(',');offset=0;selected=null;});
 $effect(()=>{const target=licensesUrl(realms,offset);revision;let active=true;loading=true;failed=false;api<Row[]>(target).then(data=>{if(active){rows=data;loading=false;}}).catch(()=>{if(active){failed=true;loading=false;}});return ()=>{active=false};});
 $effect(()=>{const license=selected;partsRevision;if(license===null)return;const target=licenseComponentsUrl(license,realms,partsOffset);let active=true;partsLoading=true;partsFailed='';api<ComponentRow[]>(target).then(data=>{if(active){parts=data;partsLoading=false;}}).catch((e:unknown)=>{if(active){partsFailed=e instanceof ApiError && e.status===400 && e.code ? e.code : 'retry';partsLoading=false;}});return ()=>{active=false};});
 function choose(license:string){selected=license;partsOffset=0;}
</script>
<div class="page">
<Panel flush>
{#if loading}<Skeleton/>{:else if failed}<ErrorState retry={()=>revision++}/>{:else if !rows.length}<EmptyState title={offset ? 'No more licenses' : 'No components recorded'} body="Sight, CI uploads and image SBOMs fill this in."/>{:else}<DataTable label="Licenses"><thead><tr><th>License</th><th>Components</th><th>Services</th></tr></thead><tbody>{#each rows as row}<tr class:chosen={row.license===selected}><td><button class="link" class:muted={row.license===UNKNOWN_LICENSE} aria-pressed={row.license===selected} onclick={()=>choose(row.license)}>{row.license}</button></td><td>{row.components}</td><td>{row.services}</td></tr>{/each}</tbody></DataTable>{/if}
{#if !failed && !loading}<Pagination {offset} count={rows.length} {loading} change={(n)=>offset=n}/>{/if}
</Panel>
{#if selected!==null}
<h2>Components under <span class="mono">{selected}</span></h2>
<Panel flush>
{#if partsLoading}<Skeleton/>{:else if partsFailed==='retry'}<ErrorState retry={()=>partsRevision++}/>{:else if partsFailed}<ErrorState message={partsFailed}/>{:else if !parts.length}<EmptyState title={partsOffset ? 'No more components' : 'No components'} body={`No component in these realms is under ${selected}.`}/>{:else}<ComponentTable label={`Components under ${selected}`} rows={parts}/>{/if}
{#if !partsFailed && !partsLoading}<Pagination offset={partsOffset} count={parts.length} loading={partsLoading} change={(n)=>partsOffset=n}/>{/if}
</Panel>
{/if}
</div>
<style>.page{display:grid;gap:var(--s3)}h2{margin:var(--s2) 0 0;font-size:var(--text-lg)}.mono{font-family:var(--font-mono)}.link{background:none;border:0;padding:0;font:inherit;color:var(--gold);cursor:pointer;text-align:left;overflow-wrap:anywhere}.link:hover{text-decoration:underline}.muted{color:var(--muted)}.chosen{background:var(--gold-soft)}</style>
