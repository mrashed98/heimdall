# Heimdall documentation site

Built with [Astro Starlight](https://starlight.astro.build) (search is Pagefind,
built in). Published to <https://mrashed98.github.io/heimdall/> by
`.github/workflows/docs.yml`.

## Run it locally

You need Node 22 or newer (`>=22.23.4`).

```bash
cd docs/site
npm install
npm run dev        # http://localhost:4321/heimdall/
```

Other commands:

| Command | What it does |
|---|---|
| `npm run build` | Production build into `dist/`, including the search index. Fails on broken internal links. |
| `npm run preview` | Serve the built site at <http://localhost:4321/heimdall/>. Search only works here, not in `dev`. |
| `npm run sync-adrs` | Copy `docs/adr/*.md` into the site (runs automatically before `dev` and `build`). |
| `npm run diagrams` | Redraw the animated diagrams in `public/diagrams/` (needs `ffmpeg`). `npm run diagrams -- ci-gate` redraws one. |

## Layout

- `src/content/docs/`: the pages (`.md` and `.mdx`). The sidebar is defined in
  `astro.config.mjs`.
- `src/content/docs/decisions/`: the ADR pages are **generated** from
  `docs/adr/` and gitignored. Only `index.md` there is hand-written.
- `src/styles/custom.css` and `src/assets/logo.svg`: theme and logo.
- `scripts/diagrams.mjs`: the animated diagrams, written as data (boxes,
  arrows and a list of story steps). Edit the scene and rerun
  `npm run diagrams`; commit the `.gif` and its `.png` poster.
- `src/pages/llms.txt.ts`, `llms-full.txt.ts` and `[...slug].md.ts`: the docs as
  plain text for AI agents, built from the same pages
  ([For AI agents](https://mrashed98.github.io/heimdall/getting-started/for-ai-agents/)).

## Writing rules

- Every flag, key, metric and route must be checked against the source code.
- Link internal pages with the base path: `/heimdall/section/page/`.
- Keep it plain and friendly; the audience includes people new to Rust and Kubernetes.
- Give every diagram alt text and say what it shows in the text beside it, so
  a screen reader or an AI agent reading the Markdown misses nothing.
