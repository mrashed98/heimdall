// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import starlightLinksValidator from 'starlight-links-validator';
import { sidebar } from './sidebar.mjs';

// https://astro.build/config
export default defineConfig({
  site: 'https://mrashed98.github.io',
  base: '/heimdall',
  // The home page is a landing page; /docs goes straight into the docs.
  redirects: { '/docs': '/heimdall/getting-started/what-is-heimdall/' },
  integrations: [
    starlight({
      title: 'Heimdall',
      description:
        'The watcher at the Bifröst: a lightweight dependency, vulnerability and release tracker for small Kubernetes clusters.',
      logo: { src: './src/assets/logo.svg' },
      favicon: '/favicon.svg',
      social: [
        {
          icon: 'github',
          label: 'GitHub',
          href: 'https://github.com/mrashed98/heimdall',
        },
      ],
      editLink: {
        baseUrl: 'https://github.com/mrashed98/heimdall/edit/main/docs/site/',
      },
      lastUpdated: true,
      customCss: ['@fontsource/cinzel/latin-700.css', './src/styles/custom.css'],
      plugins: [starlightLinksValidator()],
      sidebar,
    }),
  ],
});
