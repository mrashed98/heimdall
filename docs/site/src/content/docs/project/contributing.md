---
title: Contributing
description: How to set up, what a good change looks like, and how pull requests flow into main.
editUrl: https://github.com/mrashed98/heimdall/edit/main/CONTRIBUTING.md
---

Thanks for helping Heimdall keep watch. This page mirrors
[CONTRIBUTING.md](https://github.com/mrashed98/heimdall/blob/main/CONTRIBUTING.md).

By taking part you agree to follow the
[Code of Conduct](https://github.com/mrashed98/heimdall/blob/main/CODE_OF_CONDUCT.md).
Found a security problem? Read the [security policy](/heimdall/project/security/)
instead of opening an issue.

## Your first pull request

The rules below look long, but a first contribution needs much less:

1. Pick an issue labelled
   [`good first issue`](https://github.com/mrashed98/heimdall/labels/good%20first%20issue)
   or [`help wanted`](https://github.com/mrashed98/heimdall/labels/help%20wanted).
   If those lists are empty, any [open issue](https://github.com/mrashed98/heimdall/issues)
   is fair game: ask in it whether it suits a first change. Leave a comment to
   say you are working on it, so others know. Questions are welcome in the issue.
2. Fork the repository on GitHub, then clone your fork and start the dev
   database. Rust (stable) and Docker are enough for most Rust changes:

   ```bash
   git clone https://github.com/<your-user>/heimdall.git
   cd heimdall
   git remote add upstream https://github.com/mrashed98/heimdall.git
   docker compose -f docker-compose.dev.yml up -d            # Postgres on localhost:5433
   export DATABASE_URL=postgres://heimdall:heimdall@localhost:5433/heimdall
   cargo fmt && cargo clippy --all-targets -- -D warnings && cargo test
   ```

   Changes to the console (`web/`) or the docs site (`docs/site/`) also need
   Node and the `npm ci` steps in [Getting set up](#getting-set-up).
3. Push a branch to your fork and open the pull request. CI runs every other
   check (Helm, audit, licenses, images, docs) for you, and the maintainer
   posts the `review-pr` status described below; you do not need the Claude
   CLI or push access.

Heimdall is built with help from Claude Code, and many commits are co-authored
by it. AI-assisted pull requests are welcome when you have read, understood
and tested every line you send.

## How changes flow

`main` is protected. Nothing lands on it except through a pull request that:

1. passes every required CI check (formatting, lints, tests, Helm chart validation, dependency audit, license check, image build, console build, docs build);
2. is approved by a code owner;
3. has all review conversations resolved;
4. is up to date with `main` (squash merge keeps history linear);
5. has a `review-pr` success on its head commit. Someone with push access
   posts it after `/review-pr` passes the change and its description
   (`scripts/review-status.sh PASS`), or carries it to a rebase that makes the
   same change (`scripts/review-status.sh carry`). A new commit needs a new
   one. So does an edit that changes the description (outside cubic's
   summary block) of a pull request from a branch in this repository.
   Dependabot and release pull requests need it too.

Direct pushes and force pushes to `main` are blocked for everyone.

## Getting set up

You need Rust (stable), Python 3 with PyYAML, Node 22.23.4 or newer, and
Docker. The full `make check` also needs helm, kubeconform, cargo-deny and syft.

```bash
git clone https://github.com/mrashed98/heimdall.git
cd heimdall
(cd web && npm ci) && (cd docs/site && npm ci)
docker compose -f docker-compose.dev.yml up -d            # Postgres on localhost:5433
export DATABASE_URL=postgres://heimdall:heimdall@localhost:5433/heimdall
cargo test
```

## Before you open a pull request

Run the checks CI runs. Each CI job calls a step of `scripts/check.sh`, so
these are the same commands:

```bash
make check     # every step (needs Postgres, Docker, helm, kubeconform, cargo-deny, syft)
make lint      # fmt, versions, links, ci-sync, scripts, clippy and web; not test, audit, licenses, docs, helm or docker
make hooks     # before every commit: `make fast` on the staged files, then `make review`
```

`scripts/check.sh --list` names the steps; `scripts/check.sh test web` runs
some of them, and `--skip docker` leaves one out. A missing tool fails the
step instead of skipping it.

`make review` runs `/review-pr`, a Claude Code review of the staged changes,
and needs the `claude` CLI; without it the hook says so and skips that
review. Skip it for one commit with `HEIMDALL_SKIP_AI_REVIEW=1 git commit`.
That local review is a check before you commit; the `review-pr` status on
the pull request is what the merge rules require.

## What a good change looks like

- **Small and focused.** One problem per pull request. Open an issue first for
  anything large, so you can agree on the approach before writing code.
- **Tested first.** Write the test that fails without your change, then make it
  pass. Database tests use `#[sqlx::test]`; HTTP clients are tested against
  `wiremock`. No real network calls in tests.
- **Readable Rust.** Heimdall is meant to be maintainable by people still
  learning Rust: plain structs and enums, no custom macros, `anyhow::Result` in
  app code, and comments that explain *why* when ownership shapes the code.
- **Fits the budget.** Heimdall must run in 1 GB RAM and 1 CPU. Avoid loading
  whole tables into memory or adding heavy dependencies.
- **Uses the project's words.** Terms such as Realm, Finding, Oath and Release
  are defined in the [glossary](/heimdall/concepts/glossary/). Hard-to-reverse
  decisions are recorded in the [architecture decisions](/heimdall/decisions/);
  if your change revisits one, update or supersede the ADR in the same pull
  request.

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`,
`docs:`, `refactor:`, `test:`, `chore:`. The pull request title becomes the squash
commit, so make it one of these.

## Working on these docs

The documentation lives in `docs/site/` (Astro Starlight). See its
[README](https://github.com/mrashed98/heimdall/blob/main/docs/site/README.md) to run it locally.
The build fails on broken internal links.

## Releases

Maintainers tag releases as `vMAJOR.MINOR.PATCH`. A tag builds the release binaries
and the multi-arch container images and publishes them to GitHub Releases and GHCR.

## License

By contributing, you agree that your contributions are licensed under the
[Apache License 2.0](/heimdall/project/license/).
