---
title: For AI agents
description: How an AI agent or script reads these docs as plain text and talks to Heimdall through its JSON API, with the calls for common tasks.
---

This page is for AI agents (and the people who set them up) that read these
docs or work with a running Heimdall. Everything here works the same for an
ordinary script.

## Read the docs as text

| What | Where |
|---|---|
| An index of every page, with a one-line description | [`/heimdall/llms.txt`](https://mrashed98.github.io/heimdall/llms.txt) |
| Every page in one file | [`/heimdall/llms-full.txt`](https://mrashed98.github.io/heimdall/llms-full.txt) |
| One page as Markdown | Add `.md` to its path: [`/heimdall/concepts/architecture.md`](https://mrashed98.github.io/heimdall/concepts/architecture.md) |

These are built from the same pages as the site, so they always match it.
Every diagram is described in the text beside it, so a text-only reader loses
nothing.

## Talk to Heimdall through the API

The CLI prints tables for people. An agent should call the
[HTTP API](/heimdall/reference/http-api/), which answers in JSON:

```bash
export HEIMDALL_URL=http://heimdall.internal:8080
export HEIMDALL_API_KEY=hd_...   # a read key, see below

curl -s -H "Authorization: Bearer $HEIMDALL_API_KEY" \
  "$HEIMDALL_URL/api/v1/findings?min_severity=high&realm=dev-k3s"
```

Errors come back as a status code and `{"error": "message"}`.

**Give an agent the least scope it needs.** A key has one scope: `read`
(look only), `ingest` (upload SBOMs, run the gate) or `admin` (everything,
including oaths and keys). An administrator creates one with:

```bash
heimdall keys create --name agent --scope read   # prints the key once
```

## Common tasks

| To | Call | Scope |
|---|---|---|
| See what needs attention | `GET /api/v1/findings?min_severity=high` | read |
| Fix the likeliest exploit first | `GET /api/v1/findings?sort=epss&order=desc` | read |
| Find where a package runs | `GET /api/v1/components?search=log4j-core&version_lt=2.17` | read |
| List realms and counts | `GET /api/v1/realms` | read |
| See a service's components | `GET /api/v1/services`, then `GET /api/v1/services/{id}/components` | read |
| Check a build | `heimdall gate ...` in CI (exit `0` pass, `1` fail, `2` unverified) | ingest |
| Check a build with no server | `heimdall scan --sbom sbom.json --fail-on high` | none |
| Accept a risk for now | `POST /api/v1/oaths` with `advisory_id`, `purl`, `service`, `realm` (or `all_realms`), `kind` (`snooze` or `ignore`) and a `reason`; `until` is required for a snooze | admin |

Every parameter and response shape is in the
[HTTP API reference](/heimdall/reference/http-api/). The words Heimdall uses
(realm, oath, finding, Sight) are in the [glossary](/heimdall/concepts/glossary/).

## Rules worth knowing

- **Exit code `2` is never a pass.** `gate` returns it when some components
  could not be checked and nothing fails the build (a failing finding gives
  `1`), or on any error. `scan` does the same unless `--fail-on none`. Treat
  `2` as "unknown", not "clean".
- **An oath needs a reason.** A snooze needs an end date; an ignore lasts 90
  days by default. Don't file one to make a gate pass without a person's
  say-so.
- **Heimdall is not on the internet.** It runs inside your network, so an
  agent needs to run somewhere that can reach it.

## Changing Heimdall's code

The repository's [`CLAUDE.md`](https://github.com/mrashed98/heimdall/blob/main/CLAUDE.md)
lists the build and check commands and the rules a change must follow. See
also [Contributing](/heimdall/project/contributing/).
