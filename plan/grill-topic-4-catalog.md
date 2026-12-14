# Grill session — Topic 4: Lab catalog and CVE pipeline

Date: 2026-12-14
Participants: owner, agent

## Settled

- Concept-first, CVE-second: every lab teaches a concept; a CVE is one target.
- Tiers T0–T4 and nine tracks: Web/API, Memory/Binary, Systems/Kernel,
  Crypto/Identity, Network/Infrastructure, Wireless/Hardware, Cloud/Container/
  CI-CD, AI/LLM/Agentic, Detection/Response, plus Foundations.
- Launch set: 28 labs — 8 CVE Tier 1, 12 CVE Tier 2, 8 concept web labs
  (reflected/stored/DOM XSS, CSRF, SQLi, SSRF, auth/IDOR, deserialization).
- Backlog: 120 concepts, 10 targets and 14 recipes; not one-click labs.
- Quality gates: vulnerable/patched, reset, isolation, license, walkthrough.
- CVE pipeline: ingest NVD/KEV/Vulhub/Nuclei/ExploitDB; score; dedupe by
  concept; generate skeleton; human review; test.
- SEED Labs is a pedagogical reference, not copied content; license/current
  platform audit is in progress.
- Hundreds of one-click labs at launch rejected as a quality/maintenance trap.

- Launch concept order: T0 HTTP/TLS/trust boundaries → reflected XSS → stored
  XSS → DOM XSS → CSRF → SQLi → SSRF → auth/IDOR → deserialization.
- Launch tracks visible: Web, Network/AD, Memory, Crypto, Wireless/BLE. Cloud
  and AI/LLM appear when their first tested lab exists; no empty tracks.
- CVE pipeline: automate ingestion, scoring, dedupe, skeleton generation and
  fixture checks; require human review for exploit code, patch, license and
  safety; never auto-publish.
- SEED Labs: CC BY-NC-SA 4.0, incompatible with GPL-3.0. Link/cite and recreate
  concepts only; no copied manuals, code, diagrams, VM images or instructor
  manuals. SEED Emulator (GPL-3.0) is separately reusable.
- First pilots: reflected XSS, SQL injection, stack overflow.

## Open

None. Topic 4 is closed.

## Out of scope

- Exact UI layout; sprint-level.
