---
title: What is Heimdall?
description: The problem Heimdall solves, how it compares with Dependency-Track, and its resource budget.
---

Every team runs more software than it can keep in its head: container images,
Helm charts, Go and npm libraries, Kubernetes itself, the operating system on
the nodes, a database on a VM somewhere. Each of those gets vulnerabilities,
new versions and, one day, an end-of-support date. Most teams hear about them
late, or by accident.

Heimdall keeps a list of what you run and watches the outside world for news
about it. It does four things:

1. **Knows what you run.** It reads your cluster (pods, nodes, Helm chart
   labels, ArgoCD Applications), image SBOMs, SBOMs uploaded from CI, and
   components you declare by hand.
2. **Matches vulnerabilities.** Every component is checked against OSV and NVD,
   plus the Kubernetes official CVE feed.
3. **Watches releases.** It polls GitHub, endoflife.date, OCI registries, Helm
   repos, Terraform registries, the Go proxy and npm, and tells you about major
   releases, fixes for CVEs you are exposed to, and end of support.
4. **Blocks bad builds.** `heimdall gate` (Hofund) fails a CI build when it
   finds vulnerabilities, using the same data, or a license your policy
   rejects. `heimdall scan` does the same with no server, in place of Trivy.

Alerts go to the [channels](/heimdall/guides/alert-channels/) you configure
(Teams, Slack, Discord, Mattermost, Telegram, PagerDuty, Alertmanager, Jira,
webhooks or email), grouped per advisory or release so one CVE is one card, and
sent once. Alertmanager is the exception: it gets one alert per finding. Heimdall is **not exposed to the internet**: the CI gate
runs on self-hosted runners that reach the in-cluster Service.

![Animated diagram of Heimdall's architecture: your cluster, CI and the image SBOM CronJob feed an inventory; scheduled loops fetch advisories and Watchers fetch releases; the matcher turns matches into findings; Gjallarhorn sends alerts to your channels. Postgres holds all state.](/heimdall/diagrams/architecture.gif)

[Architecture](/heimdall/concepts/architecture/) walks through the diagram step by step.

## Find your way

| I want to | Read |
|---|---|
| Try it on my laptop in a few minutes | [Quick start](/heimdall/getting-started/quick-start/) |
| Install it in a cluster | [Install on Kubernetes](/heimdall/getting-started/kubernetes/) |
| Run it on a VM or with Docker Compose | [Without Kubernetes](/heimdall/getting-started/without-kubernetes/) |
| Stop vulnerable builds in CI | [CI gate](/heimdall/guides/ci-gate/) or [scan without a server](/heimdall/guides/ci-scan/) |
| Get alerts in Slack, Teams or elsewhere | [Alert channels](/heimdall/guides/alert-channels/) |
| Accept a risk for a while | [Managing oaths](/heimdall/guides/oaths/) |
| Learn the names (Realm, Oath, Sight…) | [Glossary](/heimdall/concepts/glossary/) |
| Script it, or let an AI agent use it | [For AI agents](/heimdall/getting-started/for-ai-agents/) |

## Heimdall and Dependency-Track

[OWASP Dependency-Track](https://dependencytrack.org) is the inspiration for
this project and a great fit for large organisations. Heimdall borrows its core
idea (keep an inventory of components and match it against advisories) and
makes different trade-offs for small clusters:

| | Dependency-Track | Heimdall |
|---|---|---|
| Aim | Component analysis for large organisations | A watcher for small clusters |
| Releases and end of support | Not the focus | First-class: major releases, fixes for CVEs you have, end-of-support dates |
| Footprint | A Java API server (2 GB RAM and 2 cores minimum) and a front end | One Rust binary (256 MB target, 1 GB cap) and Postgres |
| Install | Docker, Docker Compose | Helm, Docker Compose, a static binary with systemd |
| Interface | Web UI | Web console, CLI and HTTP API |
| CI gate | Upload, then poll for the result | One synchronous call, answered within 60 seconds |

Heimdall is a clean-room implementation: Dependency-Track is a reference for
concepts only, and no code is ported.

## The resource budget

Heimdall is built to fit a small, shared cluster:

- Container limit: **1 GB of memory and 1 CPU**.
- Steady-state memory target: **256 MB or less**.
- Postgres is external and is the only state. See
  [ADR 0001](/heimdall/decisions/0001-external-postgres/).
- Heimdall mirrors neither OSV nor NVD: it asks for what it needs and keeps
  only advisories that match your inventory. See
  [ADR 0002](/heimdall/decisions/0002-advisories-without-mirrors/).
- Heavy work (generating SBOMs for images) runs in a separate CronJob with its
  own limits, never inside the main pod.

## What Heimdall does not do (yet)

Heimdall has no multi-tenancy (one instance, one organisation, with realms
inside it), and no policy engine on the server: the CI gate and `heimdall
scan` fail a build on severity and on a license allow or deny list given to
the CLI, but the server keeps no policies and opens no findings for
licenses.
Planned work is in the
[backlog](https://github.com/mrashed98/heimdall/issues?q=is%3Aissue+is%3Aopen+label%3Aenhancement).

## Next steps

- [Quick start](/heimdall/getting-started/quick-start/): run it on your laptop.
- [Install on Kubernetes](/heimdall/getting-started/kubernetes/): the Helm chart.
- [Glossary](/heimdall/concepts/glossary/): what Realm, Oath and the other names mean.
