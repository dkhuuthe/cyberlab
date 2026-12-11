# CyberLab — v0.6.5.1.2.4.5 preview
Linux/Raspberry Pi defensive network monitoring, Rust IDS and WiFi telemetry, local SOC and ML.

This repository consolidates the v0.6.5.1.2 platform, adaptive dashboard storage, WiFi monitoring and operational add-ons. The new WiFi agent uses read-only Generic Netlink requests (GET_INTERFACE, GET_STATION, GET_SURVEY). It does not scan or change radio settings. Survey data may be absent on a particular driver.

## Existing installation upgrade
Requires the exact v0.6.5.1.2.4.2 SOC source and installed WiFi timer with SOC read permissions. See [Vietnamese instructions](docs/UPGRADE-V0651243-VI.md). `bash install.sh --check`, `bash wifi-agent/build.sh`, `sudo bash install.sh --upgrade`. Full build: `bash build.sh` as ordinary user. No fresh-host automated installer is supplied; existing historical installation procedures require manual review.

## Repository
`ids`, `dashboard`, `ml`, `admin`, `access-broker`, `node-agent`, `packet-agent`, `stream-agent`, `dpi-agent`, `file-agent`, `wifi-agent`, `ops`, `systemd`, `tests`, `docs`. Operational add-ons are independent, not automatically installed. Existing configuration and runtime data stay on the host. Review example addresses/MACs before public publication. No license selected; repository owner must choose one and review dependency licenses before public distribution.

## Status
Preview. Python regression and JavaScript syntax checked locally; Rust compiler and real WiFi hardware unavailable in build environment. CI configuration provided, not executed. No automatic incident response or radio changes added. Keep SOC loopback-only and use SSH forwarding. See SECURITY.md.

## v0.6.5.1.2.4.4
Upgrade existing v0.6.5.1.2.4.3: see [upgrade guide](docs/UPGRADE-V0651244-VI.md). No Rust rebuild required.

## v0.6.5.1.2.4.5 — Advanced SOC Visualization & AI WiFi Analysis
Upgrade exact v0651244 with `bash install.sh --check` and `sudo bash install.sh --upgrade`. See [Vietnamese upgrade guide](docs/UPGRADE-V0651245-VI.md). Hourly observed channel utilization, AP association topology, minute risk history, bounded pseudonymous AI analysis. Existing security scoring and radio configuration unchanged. Preview: Python and JS checked, hardware/browser/live LLM not tested for this release.

Latest preview: v0.6.5.1.2.4.6. See docs/UPGRADE-V0651246-VI.md.

Current release: v0.6.5.1.2.4.8. See docs/UPGRADE-V0651247-VI.md.

Latest preview: v0651250. See docs/UPGRADE-V0651250-VI.md.

Current preview: v0651251. See docs/UPGRADE-V0651251-VI.md.

Current preview: v0651253. See [upgrade guide](docs/UPGRADE-V0651253-VI.md).

Latest preview: v0651254 — see docs/UPGRADE-V0651254-VI.md.

Current preview: v0651255. See docs/UPGRADE-V0651255-VI.md.
