// The sidebar, shared by astro.config.mjs and the llms.txt index
// (src/lib/llms.ts), so both list pages in the same order.
export const sidebar = [
  {
    label: 'Getting started',
    items: [
      { slug: 'getting-started/what-is-heimdall' },
      { slug: 'getting-started/quick-start' },
      { slug: 'getting-started/kubernetes' },
      { slug: 'getting-started/without-kubernetes' },
      { slug: 'getting-started/for-ai-agents' },
    ],
  },
  {
    label: 'Concepts',
    items: [
      { slug: 'concepts/glossary' },
      { slug: 'concepts/architecture' },
      { slug: 'concepts/matching' },
      { slug: 'concepts/alerts' },
    ],
  },
  {
    label: 'Guides',
    items: [
      { slug: 'guides/web-ui' },
      { slug: 'guides/sign-in-access-control' },
      { slug: 'guides/ci-gate' },
      { slug: 'guides/ci-scan' },
      { slug: 'guides/oaths' },
      { slug: 'guides/alert-channels' },
      { slug: 'guides/teams' },
      { slug: 'guides/watching-infrastructure' },
      { slug: 'guides/private-registries' },
      { slug: 'guides/monitoring' },
    ],
  },
  {
    label: 'Reference',
    items: [
      { slug: 'reference/configuration' },
      { slug: 'reference/cli' },
      { slug: 'reference/http-api' },
      { slug: 'reference/metrics' },
      { slug: 'reference/helm-values' },
      { slug: 'reference/environment-variables' },
    ],
  },
  {
    label: 'Architecture decisions',
    collapsed: true,
    items: [{ autogenerate: { directory: 'decisions' } }],
  },
  {
    label: 'Project',
    items: [
      { slug: 'project/contributing' },
      { slug: 'project/security' },
      { slug: 'project/license' },
      { slug: 'project/acknowledgements' },
      { slug: 'project/changelog' },
    ],
  },
];
