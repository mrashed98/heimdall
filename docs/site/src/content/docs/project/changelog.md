---
title: Changelog
description: Where to find release notes for each Heimdall version.
---

The highlights of each version. The full list of changes, generated from
commit titles, is in
[CHANGELOG.md](https://github.com/mrashed98/heimdall/blob/main/CHANGELOG.md), and
[GitHub Releases](https://github.com/mrashed98/heimdall/releases) has the
binaries, checksums, container image tags and the Helm chart of each version.

## Unreleased

## 0.7.0

- **OSV cache for `heimdall scan`.** `--cache-dir` (and the action's `cache`
  input, on by default) keeps OSV's answers between runs: unchanged advisory
  records are not downloaded again, and when OSV is down a scan uses the
  cache, without a request, if it holds an answer from the last 7 days for every
  package and every record those answers need, and says so; otherwise it
  falls back to the GitHub Advisory Database. A Debian CVE whose record cannot be read now
  leaves its package unverified. See
  [OSV cache](/heimdall/guides/ci-scan/#osv-cache).

- **Scan without a server.** `heimdall scan` and a GitHub Action at the root
  of the repository (`uses: mrashed98/heimdall@<tag>`) check an image, a
  directory or an SBOM against OSV, with no Heimdall server, and fail the
  build: a replacement for trivy-action. SARIF for code scanning, a job
  summary, JSON, and `.trivyignore` files. `fail-build` and
  `fail-on-unverified` choose which verdicts fail the step. A Debian advisory
  is reported as one finding per CVE it fixes, rated by that CVE. See
  [Scanning in CI without a server](/heimdall/guides/ci-scan/).
- **License policy in CI.** `--license-allow`, `--license-deny` and
  `--fail-on-unknown-license` on `heimdall scan` and `heimdall gate`, and the
  same inputs on both actions, fail a build on a license the policy rejects.
  Common names (`GPLv3`, `Apache 2.0`) and deprecated SPDX ids (`GPL-2.0`,
  `LGPL-2.0+`) match their current SPDX ids.
- **Debian point releases.** A package whose SBOM names a Debian point
  release (`distro=debian-10.6`) is now checked against OSV's `Debian:10`;
  before, OSV found nothing for it. **After upgrading**, a server watching
  such images opens the Debian findings it missed, and alerts on the critical
  and high ones.

## 0.6.0

- **Licenses.** Heimdall keeps the licenses each component's SBOM declares
  (SPDX id, else name, else the whole expression). The service Components
  tab and Find a component show them, or "unknown" when an SBOM gave none,
  and the new Licenses page counts the components and services under each
  license and lists the components under one. In the API: `licenses` on
  component rows, `GET /api/v1/components?license=`, and
  `GET /api/v1/licenses`. See the
  [HTTP API](/heimdall/reference/http-api/#get-apiv1licenses).
- **Component search pages past 10,000 matches.** `GET /api/v1/components`
  without `version_lt` no longer answers `400` when more than 10,000
  components match; it pages them. With `version_lt` the cap stays.

## 0.5.0

- **Trends.** Heimdall records the open findings per severity each day, per
  realm and per service. The Overview charts open critical and high findings
  over 90 days, and a service's page shows a 90-day line of its critical and
  high findings. The counts are in `GET /api/v1/trends` and
  `GET /api/v1/services/{id}/trend` and kept for `retention.trends_days`
  (365 by default). See the
  [HTTP API](/heimdall/reference/http-api/#get-apiv1trends).
- **Component search.** Inventory → Find a component lists every service and
  image carrying a package, optionally only versions below a given one ("where
  do we run log4j-core below 2.17?"), within the realms you can read. The same
  search is `GET /api/v1/components`; see the
  [HTTP API](/heimdall/reference/http-api/#get-apiv1components).

## 0.4.0

- **Sight for Docker.** Heimdall can read a Docker host's running containers
  (`sight.docker` in `heimdall.yaml`, or `heimdall sight --docker`) and track
  them like a cluster's pods: each container is a service `<host>/<name>`.
  A host is identified by its Docker engine ID and its scan only replaces
  that host's services, so a realm can hold a cluster and Docker hosts
  together. See [Sight for
  Docker](/heimdall/getting-started/without-kubernetes/#sight-for-docker).
- **Mattermost and Jira channels.** `type: mattermost` posts to an incoming
  webhook; `type: jira` opens one issue per alert (Jira Cloud or Data Center),
  in `heimdall.yaml` or the console. See
  [Mattermost](/heimdall/guides/alert-channels/#mattermost) and
  [Jira](/heimdall/guides/alert-channels/#jira).
- **A broken channel no longer discards alerts.** A 401, 403, 404 or 410 from
  any channel, a Jira 400 that names a field other than the summary or
  description, and Telegram's `chat not found` or a supergroup upgrade mean
  the channel is wrong (credentials, permissions, settings, or a deleted
  webhook or chat). The channel's queue now
  waits and retries until it is fixed, as a failed SMTP login already did.
- **Alert channels in the console.** Settings → Alert channels lists every
  channel, from `heimdall.yaml` and from the console, with its delivery health.
  Admins can add, edit, delete and test channels of every type there, with no
  restart. Secrets entered in the console are encrypted in Postgres under the
  new `HEIMDALL_SECRET_KEY` (32 random bytes, base64; add it to the Secret named
  by `existingSecret` and back it up). Without the key Heimdall runs as before
  and adding or editing console channels is off; existing ones can still be
  deleted. The same operations are available as
  `/api/v1/channels` for admin keys. See [Managing channels in the
  console](/heimdall/guides/alert-channels/#managing-channels-in-the-console)
  and [ADR 0005](/heimdall/decisions/0005-encrypted-channel-secrets/).
- **Telegram `chat_id` changes reach queued alerts.** The chat is read from the
  channel when an alert is sent, not when it is queued. This applies to
  channels in `heimdall.yaml` as well as console channels: alerts waiting in the
  queue go to the new chat after you change `chat_id`.
- **Channel destinations are checked.** No channel sends to link-local or
  cloud metadata addresses, redirects are no longer followed (a channel whose
  server redirects keeps its alerts queued and says why), and each send
  connects only to the addresses it checked. Behind an `HTTP_PROXY` or
  `HTTPS_PROXY`, the proxy connects instead, so block those addresses there
  too ([Behind a proxy](/heimdall/guides/alert-channels/#behind-a-proxy)). The new
  `console_channels.allowed_hosts` limits where console channels may send. See
  [Where channels may send](/heimdall/guides/alert-channels/#where-channels-may-send)
  and [ADR 0006](/heimdall/decisions/0006-channel-destinations/).

