import type { APIRoute, GetStaticPaths } from 'astro';
import type { CollectionEntry } from 'astro:content';
import { pages, plain, text } from '../lib/llms';

export const getStaticPaths: GetStaticPaths = async () =>
  (await pages()).map((entry) => ({ params: { slug: entry.id }, props: { entry } }));

export const GET: APIRoute = ({ props }) => plain(text(props.entry as CollectionEntry<'docs'>));
