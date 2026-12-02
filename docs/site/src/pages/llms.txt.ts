import type { APIRoute } from 'astro';
import { plain, sections, SITE } from '../lib/llms';

export const GET: APIRoute = async () => {
  const groups = (await sections()).map(({ label, pages }) => [
    `## ${label}`,
    '',
    ...pages.map((e) => `- [${e.data.title}](${SITE}/${e.id}.md): ${e.data.description ?? ''}`.trimEnd()),
    '',
  ]);
  const body = [
    '# Heimdall',
    '',
    '> A lightweight dependency, vulnerability and release tracker for small Kubernetes clusters: one Rust binary and Postgres. It keeps an inventory of what you run, matches it against OSV and NVD, watches releases and end of support, alerts your channels, and gates CI builds.',
    '',
    `Every page below is plain Markdown. All pages in one file: ${SITE}/llms-full.txt. Start with "For AI agents" (${SITE}/getting-started/for-ai-agents.md).`,
    '',
    ...groups.flat(),
  ].join('\n');
  return plain(body);
};
