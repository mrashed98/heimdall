import type { APIRoute } from 'astro';
import { pages, plain, text } from '../lib/llms';

export const GET: APIRoute = async () => plain((await pages()).map(text).join('\n---\n\n'));
