# Lab catalog strategy

## Principle: concept-first, CVE-second

A lab teaches a concept. A CVE is one possible target for that concept. Each lab
is keyed by a stable `concept_id` (for example `web.xss.stored`), not by a CVE.
CVEs become variants, targets, or recipes. This keeps the catalog teachable,
diverse and current.

Three content types:

| Type | What it is | Example |
|---|---|---|
| **Concept lab** | A small target built to isolate one idea | reflected XSS, CSRF, SQLi, SSRF, race condition |
| **CVE lab** | A real vulnerable product, mapped to a concept | Log4Shell, EternalBlue, Vite RCE |
| **Recipe** | Manual notes for a target too heavy or risky to automate | Exchange ProxyLogon, firmware crash |

## Tiers

| Tier | Name | Audience | Length |
|---|---|---|---|
| T0 | Foundations | first lab, no CVE | 20–40 min |
| T1 | Classic | beginner, known bug class | 30–60 min |
| T2 | Current | intermediate, 2024–2026 products | 45–90 min |
| T3 | Advanced | multi-step, chained, VM/AD | 1–3 h |
| T4 | Research | CTF-like, custom exploit work | 3 h+ |

## Tracks

- **Web & API** — XSS, CSRF, SQLi, SSRF, auth/IDOR, deserialization, file upload,
  JWT, CSP, request smuggling, cache poisoning.
- **Memory & Binary** — stack/heap overflow, format string, UAF, ROP, mitigations.
- **Systems & Kernel** — TOCTOU, privilege escalation, seccomp, kernel basics.
- **Crypto & Identity** — TLS, padding oracle, JWT, weak randomness, PKI, OAuth.
- **Network & Infrastructure** — SMB/RDP, Kerberos, NTLM relay, DNS, pivoting,
  firewalls, VPN.
- **Wireless & Hardware** — WPA/WPS, KRACK, Fast Pair, GATT, BLE pairing,
  hardware interfaces.
- **Cloud, Container & CI/CD** — Docker/K8s misconfig, metadata SSRF, registry,
  supply chain, build pipelines.
- **AI/LLM & Agentic** — prompt injection, RAG poisoning, tool abuse, model
  supply chain, agent boundaries.
- **Detection & Response** — log signatures, EDR, network detection, triage.
- **Foundations** — Linux, networking, HTTP, TLS, shells, evidence.

## Launch size

Do not launch hundreds. Launch a curated **28 labs**:

- 8 CVE Tier 1 containers from `research/upstream/lab-cves.md`;
- 12 CVE Tier 2 containers;
- 8 concept web labs: reflected XSS, stored XSS, DOM XSS, CSRF, SQLi, SSRF,
  auth/IDOR, deserialization.

The XSS family has eight concepts in the backlog; three ship at launch
(reflected, stored, DOM).

Also maintain 10 targets and 14 recipes as separate content types, plus a
**120-concept backlog**. These are post-1.0; v1.0 ships the 28 launch labs only.
A target or recipe becomes a lab only after the gates.

## First pilots

Before authoring the other 25, ship three pilots:

1. reflected XSS;
2. SQL injection;
3. stack overflow.

They exercise web output encoding, server-side query handling and memory safety,
and they validate the schema, fixture harness, attacker container and review
process.

## Launch tracks

Visible at launch: Web & API, Network & Infrastructure, Memory & Binary,
Crypto & Identity, Wireless & Hardware. Cloud/Container, AI/LLM, Systems &
Kernel and Detection & Response appear when their first tested lab exists; no
empty tracks.

## Recommended paths

- **Web fundamentals** — T0 HTTP → reflected XSS → stored XSS → DOM XSS → CSRF →
  SQLi → auth/IDOR → SSRF → deserialization.
- **Network starter** — T0 Linux/network → SMB/RDP → EternalBlue → AD basics.
- **Memory starter** — T0 C/gdb → stack overflow → format string → UAF.
- **Wireless/BLE** — T0 radio → WPS → KRACK → WhisperPair → GATT.
- **Cloud** — Docker → metadata SSRF → registry → K8s misconfig.
- **AI security** — prompt injection → RAG poisoning → tool abuse.
- **Detection** — log signature → EDR → network detection → triage.

Each lab declares `concept_id`, `recommended`, `prerequisites`, `track`, `tier`,
`time_minutes`, `destructive`, and `cve` (optional).

## CVE-to-lab pipeline

The pipeline is a funnel with hard gates, not a score-first ranking.

1. **Ingest** NVD, CISA KEV, EPSS, Vulhub, Nuclei, ExploitDB, Metasploit, OSV
   and vendor advisories.
2. **Gate** license, safety, reproducibility and pedagogy before scoring.
3. **Deduplicate by `concept_id`**, not by CVE. One XSS lab is not improved by
   ten XSS CVEs.
4. **Score** installed base, concept value, target availability, check quality
   and containment.
5. **Generate a skeleton** `lab.yaml`, target compose/VM, attacker container,
   `expected.json`.
6. **Human review** of exploit, patch, detection and safety.
7. **Build vulnerable and patched twins**; the patched run must fail.
8. **Test** reset, isolation, resource limits, no host execution, two clean runs.
9. **Publish** only when all gates pass; otherwise keep as a backlog target or
   recipe.

## Quality gates

A lab ships only if:

- the target starts in under three minutes (containers);
- the exploit works deterministically on the first or second attempt;
- the patched twin fails every time;
- reset removes containers, volumes, persistence and ports;
- the attacker runs in its container, not on the host;
- the default guard rejects host mounts, Docker socket, privileged, host
  network and public targets;
- the license is compatible and the source is recorded in `sources.lock`;
- the walkthrough explains the code, the patch and the detection;
- two clean runs pass on the target host.

## SEED Labs

SEED Labs is a **pedagogical reference, not a content source**. Its labs and
materials are CC BY-NC-SA 4.0: non-commercial, share-alike and incompatible with
bundling into a GPL-3.0 product. We may link to SEED, cite it, and recreate the
concepts with original text, code and targets. We do not copy manuals, lab code,
diagrams, VM images or instructor manuals. The separate SEED Emulator is
GPL-3.0 and may be evaluated for reuse with attribution.

The report is `research/upstream/seed-labs-analysis.md`.

## Why not hundreds at launch

Hundreds of one-click labs means hundreds of images, CVEs, licenses, patches and
broken links. The product would be judged by the labs that fail. The catalog can
be large; the **shipped, tested lab set** stays curated and grows by review.
