# SEED Labs as a Pedagogical Reference and a Concept-First Lab Catalog for Crucible

Research date: 14 December 2026. Facts were checked against live sources on that date. No SEED content is reproduced here; lab names and concepts are paraphrased. No exploit or service was run.

## Contents

- [1. What SEED Labs is](#1-what-seed-labs-is)
- [2. SEED catalog by category](#2-seed-catalog-by-category)
- [3. SEED versus modern intentionally vulnerable targets](#3-seed-versus-modern-intentionally-vulnerable-targets)
- [4. A concept-first lab taxonomy for Crucible](#4-a-concept-first-lab-taxonomy-for-crucible)
- [5. A deep CVE-to-lab pipeline](#5-a-deep-cve-to-lab-pipeline)
- [6. Launch catalog size and backlog](#6-launch-catalog-size-and-backlog)
- [7. Licensing table](#7-licensing-table)
- [8. Concrete next steps](#8-concrete-next-steps)

## Executive summary

- **SEED Labs is one of the best-known academic collections of concept-first security labs.** It started in 2002, reports 1,180 adopting institutions, and covers software, web, network, crypto, blockchain, hardware, and mobile security. Its strongest material is still memory safety, network protocol internals, classic cryptography, and race conditions.
- **SEED is not a content source for Crucible.** The labs and associated materials are licensed CC BY-NC-SA 4.0: non-commercial, share-alike, and incompatible with distributing them inside a GPL-3.0 product. Crucible may link to SEED, cite it, and recreate the *concepts* with original text, code, and targets. It may not copy the manuals, lab code, diagrams, VM images, or instructor manuals.
- **SEED is maintained, but unevenly.** The GitHub repository was active in November 2026, but the public website's newest lab announcement is from 2022. SEED 2.0 targets Ubuntu 20.04 and Docker; ARM support is partial; mobile labs are unsupported; the AI folder was removed in July 2026 and has not been published; several labs are pinned to Ubuntu 12.04 or 16.04.
- **No modern target replaces a curriculum.** Juice Shop, DVWA, WebGoat, Vulhub, Metasploitable, HackTheBox, TryHackMe, and PortSwigger each solve a different problem. Juice Shop and PortSwigger are current but discovery-first or hosted; Vulhub is a CVE zoo; Metasploitable is a museum; SEED is the pedagogy.
- **Crucible should be concept-first, not CVE-first.** A lab is keyed by a concept (for example `web.xss.stored`), not by a CVE. CVEs become variants, targets, or recipes. This is how the catalog stays teachable while remaining current.
- **Launch with 28 tested labs, 10 targets, and 14 recipes.** Keep a 120-concept backlog and promote only after the gates. A lab that cannot build a vulnerable/patched pair and pass a deterministic probe is not a lab.
- **The CVE pipeline is a funnel with hard gates.** Ingest NVD, KEV, EPSS, Vulhub, Nuclei, ExploitDB, Metasploit, OSV, and vendor advisories; normalize; gate on license, safety, reproducibility, and pedagogy; deduplicate by concept; generate a skeleton; build vulnerable and patched fixtures; test both; publish only after two clean runs.
- **XSS deserves a family, not one lab.** Reflected, stored, DOM, CSP, sanitizer/Trusted Types, framework escaping, blind/admin-bot, and XSS-to-CSRF chain are distinct concepts. Launch three, backlog five.
- **Concrete next step:** write the lab schema and licensing policy, build the vulnerable/patched fixture harness, and ship three pilot labs (reflected XSS, SQL injection, stack overflow) before authoring the other 25.

---

## 1. What SEED Labs is

### 1.1 Identity and scale

SEED (SEcurity EDucation) is a project by Wenliang Du, started in 2002 at Syracuse University and now associated with Zhejiang University. The project reports 1.3 million USD in NSF funding and 1,180 adopting institutions worldwide ([seedsecuritylabs.org](https://seedsecuritylabs.org/), [about](https://seedsecuritylabs.org/about_us.html)). It produces:

- **SEED Labs**: hands-on exercises, each with a manual, setup, tasks, and submission.
- **SEED Books**: *Computer & Internet Security: A Hands-on Approach*, 3rd edition ([handsonsecurity.net](https://www.handsonsecurity.net/)).
- **SEED Lectures**: recorded courses covering a subset of the labs.
- **SEED Emulator**: a Python framework for building miniature Internets with Docker ([seedsecuritylabs.org/emulator](https://seedsecuritylabs.org/emulator/)).
- **Instructor manuals**: private, watermarked, request-only supplements containing solutions ([instructor_manual.html](https://seedsecuritylabs.org/instructor_manual.html)).

The public site says "40+ labs"; the repository contains about 45–48 modules depending on how multi-part DNS/BGP/VPN labs and the cross-listed Shellshock lab are counted.

### 1.2 Versions and runtime matrix

| Version | Base environment | Status | Container use | Notes |
|---|---|---|---|---|
| **SEED Labs 2.0** | Ubuntu 20.04 64-bit VM | Current | Docker for target services in many labs | The site calls it officially released; most labs revised; web targets moved into containers |
| **SEED Labs 1.0** | Ubuntu 16.04 32-bit VM | Phased out | No | Still downloadable, no support |
| **Legacy 12.04** | Ubuntu 12.04 VM | Legacy | No | Only for labs whose bugs no longer work on newer kernels, notably Dirty COW and Heartbleed |

The 2.0 runtime is still a **VM plus Docker**, not a single container. The student works inside an Ubuntu 20.04 VM; many labs start target containers on an internal Docker network. The web labs can be done from a generic Ubuntu 20.04 machine with Docker because the web server is in a container, but the manual still assumes the SEED VM for tooling and browser. Ubuntu 20.04 reached the end of standard support in April 2025; SEED remains usable with ESM and is still widely deployed in courses, but it is no longer a modern base image.

Supported platforms:

- **Intel/AMD**: VirtualBox VM, cloud VM, or a generic Ubuntu 20.04 host with Docker.
- **Apple Silicon**: VMware Fusion Player with Ubuntu 22.04, because the prebuilt Ubuntu 20.04 VM does not run under VirtualBox on M1/M2. Support is partial and tracked in the ARM testing table ([lab setup](https://seedsecuritylabs.org/labsetup.html), [ARM lab testing](https://github.com/seed-labs/seed-labs/blob/master/lab-setup/apple-arm/Lab_Testing.md)).
- **ARM64**: several labs are ported; buffer overflow (Set-UID), return-to-libc, Dirty COW, Heartbleed, Meltdown, and Spectre are marked "will not port" or unsupported.
- **Cloud**: any Ubuntu 20.04 VM with 1 CPU and 2 GB RAM can run the container-based labs ([lab setup](https://seedsecuritylabs.org/labsetup.html)).
- **Windows/macOS host**: not native; a VM is required.

The container model matters for Crucible. Several network labs use `privileged: true`, `network_mode: host`, `cap_add`, or kernel sysctls. For example, the TCP attacks compose file uses privileged containers and host networking; the VPN tunnel lab adds capabilities and sysctls ([TCP_Attacks compose](https://github.com/seed-labs/seed-labs/blob/master/category-network/TCP_Attacks/Labsetup/docker-compose.yml), [VPN_Tunnel compose](https://github.com/seed-labs/seed-labs/blob/master/category-network/VPN_Tunnel/Labsetup/docker-compose.yml)). These labs cannot run under a hardened rootless Podman default. They are candidates for a dedicated VM or an explicitly labeled "host-integrated" advanced mode, not the default catalog.

### 1.3 Maintenance status

The repository is not abandoned:

- Last push: **11 November 2026**; about 1,452 commits; 20 open issues and 4 open pull requests ([GitHub repo](https://github.com/seed-labs/seed-labs), [commits](https://github.com/seed-labs/seed-labs/commits/master/)).
- Recent work includes a lab-setup testing framework and Shellshock testing (November 2026), Firefox network tool updates in the XSS lab (August 2026), and an AI folder that was removed on 29 July 2026 with the note that it will move back once complete.
- The public website's "New Labs (2022)" is still the newest news item; there is no release cadence, changelog, or support SLA.
- Mobile labs are explicitly marked "no longer supported" and "will be removed soon" ([Mobile labs](https://seedsecuritylabs.org/Labs_20.04/Mobile/)).
- SEED 1.0 is being phased out; 12.04 is legacy.
- The instructor manuals are separate from the public repository and are not open content.

The fair characterization is: **actively maintained by a small academic team, with a long tail of labs in different states of freshness.** It is a reference library, not a product with compatibility guarantees.

### 1.4 Licensing: the hard constraint

The repository's `LICENSE.md` is unambiguous: all SEED labs and associated materials use **Creative Commons Attribution-NonCommercial-ShareAlike 4.0 International (CC BY-NC-SA 4.0)** ([LICENSE.md](https://github.com/seed-labs/seed-labs/blob/master/LICENSE.md), [license deed](https://creativecommons.org/licenses/by-nc-sa/4.0/)).

It is **not** a bespoke "educational-use-only" license. It is a general Creative Commons license that permits non-commercial educational use and adaptation, requires attribution and ShareAlike, and forbids commercial use. That distinction matters: a school can use and remix it; a product cannot bundle it.

That means:

- **NonCommercial**: you may not use the material "for commercial advantage or monetary compensation." A free GPL-3.0 app can still be commercial if it is sold, bundled with a paid service, or distributed by a company as part of an offering. The boundary is fact-specific and needs legal review.
- **ShareAlike**: if you remix, transform, or build upon the material, you must distribute your contribution under the same license.
- **Attribution**: you must credit the author, link the license, and indicate changes.
- **No additional restrictions**: you cannot add GPL-style terms that conflict with the CC terms.

CC BY-NC-SA 4.0 is **not an OSI-approved open-source license**, despite the repository README's phrase "open-source licenses." It lacks the commercial-use permission in the Open Source Definition. It is also a content license, not a software license: it has no patent grant and is a poor fit for code.

**Can SEED content be copied into a GPL-3.0 project? No.** A combined or derivative work cannot simultaneously satisfy:

- GPL-3.0, which permits commercial use and requires the whole work to be GPL-3.0; and
- CC BY-NC-SA 4.0, which forbids commercial use and requires derivatives to remain CC BY-NC-SA 4.0.

Even if Crucible itself is free and never sold, the NC restriction follows the SEED material and would restrict downstream commercial redistribution that GPL-3.0 expressly allows. The ShareAlike clause would also force the combined work under CC BY-NC-SA, which is incompatible with GPL-3.0's source and notice requirements. Do not treat "we are GPL-3.0" as permission.

The only clean paths for shipping SEED content are a **separate non-commercial distribution under CC BY-NC-SA 4.0** (not linked into the GPL-3.0 binary), or a **written license from the copyright holder**. Neither is a good default for Crucible. The concept-recreation path is simpler and safer. This is a practical reading, not legal advice; confirm the NC boundary with counsel before shipping any SEED-derived material.

There is one important exception: **the SEED Emulator is a separate GPL-3.0 project**. Its `LICENSE.txt` is GPL-3.0, and its README says the software is GPL-3.0 ([seed-emulator](https://github.com/seed-labs/seed-emulator)). That code can be reused in a GPL-3.0 work with attribution, subject to the usual GPL obligations and to the licenses of any third-party components it pulls in. The emulator's *output* may include third-party images and software; those are separate.

The instructor manuals are not public content. They are watermarked, request-only, and limited per instructor. They are not a reuse source at all.

### 1.5 What Crucible may reuse, link to, or must recreate

| Action | What | Why |
|---|---|---|
| **Reuse** | SEED Emulator code (GPL-3.0) | Compatible with Crucible's GPL-3.0, with attribution and source obligations |
| **Reuse** | Ideas, concepts, lab topics, threat models | Ideas and methods are not copyrightable; the expression is |
| **Reuse** | Public facts: lab names, category names, CVE/CWE mappings | Factual references, with attribution |
| **Link to** | Individual SEED lab pages and the SEED site | Linking is not copying; do not frame or imply endorsement |
| **Link to** | SEED book, lectures, emulator docs | Reference material for learners |
| **Recreate** | Every lab manual, task text, diagram, vulnerable program, setup script, VM image | CC BY-NC-SA 4.0 is incompatible with the product license |
| **Recreate** | Elgg-based XSS/CSRF targets, old Ubuntu images, 32-bit binaries | Outdated and/or licensed as part of SEED |
| **Do not use** | Instructor manuals, solutions, watermarked PDFs | Private, not public, explicitly traced |
| **Do not use** | SEED name or logo as an endorsement | Trademark and misrepresentation risk |

A safe pattern is a "Reference" card in the lab UI: "Concept inspired by SEED Labs; independent text, code, and target. See the original lab at [URL]." That is attribution of an idea, not a derivative distribution.

A repository-level license also does not override third-party components inside a SEED image. Elgg, Ubuntu packages, and the various tools each carry their own licenses; the SEED CC license is not a blanket clearance for everything in the VM. This is another reason to treat the VM as a user-supplied environment, not a redistributable artifact.

The SEED book and lecture videos are separate works. The repository's CC license does not automatically cover them; treat them as references and do not copy them into the product.

If Crucible wants to support SEED without distributing it, a **"Bring your own SEED" target** is a clean option: detect a user-installed SEED VM, launch it on a host-only network, and link to the original manuals. The user obtains SEED under its own license; Crucible ships no SEED content. The SEED Emulator (GPL-3.0) can be evaluated separately for BGP/DNS infrastructure labs, but it is a Python/Docker system and should be adopted only if its weight is justified.

---

## 2. SEED catalog by category

The list below follows the public SEED 2.0 categories. Difficulty is a Crucible estimate on a 1–5 scale (1 foundation, 2 classic, 3 intermediate, 4 advanced, 5 expert). "Container" means the target service is containerized; it does not mean the whole lab runs rootless.

### 2.1 Software security

| Lab | Concepts | Prerequisites | Difficulty | Container | Gaps |
|---|---|---|---|---|---|
| Environment Variable and Set-UID | Environment variables, privileged programs, `system()` side effects, dynamic linker | C, Linux processes, shell | 2 | Yes (target) | Good classic; needs modern container/namespace context |
| Buffer Overflow (Set-UID) | Stack layout, shellcode, return address, canary, ASLR, 32/64-bit | C, gdb, x86-64 assembly, ELF | 4 | VM/32-bit libs | No heap, no modern mitigations beyond the basics |
| Buffer Overflow (Server) | Remote stack overflow, reverse shell, network harness | C, gdb, sockets, assembly | 4 | Yes (target) | Same; server harness is useful |
| Buffer Overflow (ARM64) | ARM64 calling convention, stack, shellcode | ARM64 assembly, gdb | 4 | VM/ARM | Apple Silicon only; not a general x86 path |
| Return-to-Libc (32-bit) | NX bypass, ABI, ROP taste | Stack overflow, C, assembly | 4 | VM/32-bit | 32-bit only; generic ROP is explicitly out of scope |
| Shellcode | Assembly, syscalls, null-free code, encoders | C, assembly, Linux syscalls | 3 | Yes | Good; no modern encoder/AV evasion |
| Format String | Format specifiers, `%n`, memory read/write, GOT | C, ABI, gdb | 4 | Yes | Excellent; 64-bit task is hard |
| Race Condition | TOCTOU, symlinks, `renameat2`, atomicity | C, Linux filesystem, processes | 3 | Yes | No web/DB/kernel race; no single-packet attack |
| Dirty COW | Kernel race, copy-on-write, privilege escalation | Linux kernel, C, VM | 4 | 12.04 VM only | Museum OS; not reproducible on modern kernels |
| Shellshock | CGI environment injection, Bash function parsing | HTTP, CGI, Bash | 3 | Yes | Classic; historical |

**What it teaches well:** the actual mechanics of memory corruption and privilege boundaries. Students write shellcode, inspect stack frames, and defeat NX. This depth is rare in modern web-focused platforms.

**What is missing:** heap exploitation (UAF, double free, tcache), type confusion, integer overflow, ROP chains beyond return-to-libc, CFI, MTE, fuzzing with ASan/UBSan, and modern compiler hardening. Dirty COW is no longer a practical lab on a current kernel.

### 2.2 Web security

| Lab | Concepts | Prerequisites | Difficulty | Container | Gaps |
|---|---|---|---|---|---|
| XSS (Elgg) | Stored XSS, cookie theft, self-propagating worm, CSP | HTTP, HTML/JS, browser devtools | 2 | Yes | Stored only; no reflected, DOM, sanitizer, Trusted Types, framework escaping, mutation XSS |
| CSRF (Elgg) | GET/POST forgery, secret token, SameSite | HTTP, cookies, SOP | 2 | Yes | No JSON CSRF, CORS misconfig, OAuth state, login CSRF |
| SQL Injection | SELECT/UPDATE injection, login bypass, prepared statements | SQL, HTTP, PHP | 2 | Yes | No blind/time-based, second-order, NoSQL, ORM, WAF bypass |
| Clickjacking (Cupcakes) | Framing, `X-Frame-Options`, frame busting | HTML, CSP | 1 | Yes | Good; narrow |
| Shellshock | CGI environment injection | HTTP, CGI, Bash | 3 | Yes | Historical |

**What it teaches well:** the classic web security model, the attacker's perspective, and the defense task. The XSS worm and CSP tasks are still conceptually useful.

**What is missing:** almost all of modern web security: reflected and DOM XSS, SSRF, auth bypass/IDOR, JWT/OAuth/SAML, deserialization, XXE, SSTI, request smuggling, cache poisoning, CORS, GraphQL/API, file upload, path traversal, prototype pollution, business logic, client-side supply chain, and browser security headers beyond CSP. The Elgg target is a 2010s PHP social application; it does not resemble a modern SPA/API stack.

### 2.3 Network security

| Lab | Concepts | Prerequisites | Difficulty | Container | Gaps |
|---|---|---|---|---|---|
| Packet Sniffing and Spoofing | Scapy, raw sockets, packet crafting, spoofing | TCP/IP, Python/C | 3 | Yes (netns) | Good; needs IPv6 and modern capture |
| ARP Cache Poisoning | ARP, MITM, forwarding | Ethernet, ARP, Scapy | 3 | Yes (netns) | No NDP/IPv6 |
| ICMP Redirect | ICMP, routing, MITM | IP, routing | 3 | Yes (netns) | Narrow |
| TCP Attacks | SYN flood, RST, session hijacking, reverse shell | TCP, Scapy, C | 4 | Privileged/host net | Requires privileged containers; no modern TCP hardening |
| Mitnick Attack | Sequence prediction, trust relationships, spoofing | TCP, `rsh`, Scapy | 4 | Yes (netns) | Historical; still a great chain |
| Local DNS Attack | DNS cache poisoning, hosts file, local resolver | DNS, Scapy | 3 | Yes (netns) | No DoH/DoT |
| Remote DNS Attack (Kaminsky) | Off-path cache poisoning, transaction IDs, source ports | DNS, Scapy | 4 | Yes (netns) | Still excellent; modern resolvers hardened |
| DNS Rebinding | Same-origin bypass, TTL, IoT | DNS, browser | 3 | Yes (netns) | Adjacent to SSRF; not a full SSRF lab |
| DNS Infrastructure | Authoritative servers, zones, delegation | DNS, BIND | 4 | Emulator | Heavy; emulator dependency |
| DNSSEC | Signing, validation, chain of trust | DNS, crypto | 4 | Emulator | Good; niche |
| DNS-in-a-Box | Build a small DNS hierarchy | DNS | 3 | Emulator | Setup-heavy |
| Firewall Exploration | nftables/iptables, stateless/stateful, connection tracking | Linux networking | 3 | Yes | Good; no eBPF/nftables modern syntax |
| Firewall Evasion | Port forwarding, SOCKS, VPN | Firewalls, SSH | 3 | Yes | Good; no modern EDR/segmentation |
| VPN Tunneling | TUN/TAP, packet encapsulation, routing | C, networking | 4 | Yes | Excellent systems lab |
| VPN (mini project) | Full VPN with TLS | C, TLS, networking | 5 | VM | Month-long; too large for a catalog lab |
| BGP Exploration and Attack | BGP, ASes, peering, prefix hijack | Routing, emulator | 4 | Emulator | Heavy; excellent for advanced |
| Morris Worm | Worm propagation, scanning, self-replication | Networking, C, emulator | 4 | Emulator | Historical; must be carefully contained |
| Heartbleed | TLS heartbeat OOB read, memory disclosure | TLS, C | 3 | 12.04 VM only | Old OpenSSL; not reproducible on modern base |

**What it teaches well:** protocol internals and the "write your own tool" ethos. The DNS, TCP, ARP, firewall, and VPN labs are still among the best ways to learn how the network actually works.

**What is missing:** IPv6/NDP, QUIC/HTTP3, TLS 1.3, eBPF, SDN, cloud VPC/security groups, zero trust, network detection, and modern wireless. The network labs also assume privileged containers and host networking, which conflicts with a rootless default.

### 2.4 Cryptography

| Lab | Concepts | Prerequisites | Difficulty | Container | Gaps |
|---|---|---|---|---|---|
| Secret-Key Encryption | Block modes, ECB/CBC, padding, IV, error propagation | Python/OpenSSL, basic crypto | 2 | Yes | No AEAD/nonce reuse |
| Padding Oracle | CBC padding, oracle, byte-at-a-time decryption | CBC, HTTP | 3 | Yes | Excellent; still relevant |
| Hash Length Extension | Merkle-Damgård, MAC, secret-prefix construction | Hashes, HTTP | 3 | Yes | Good; HMAC defense |
| MD5 Collision | Collision generation, file integrity | Hashes, C | 3 | Yes | Historical; still useful for integrity |
| RSA | Modular arithmetic, textbook RSA, PKCS#1, signatures | Number theory, Python | 3 | Yes | No OAEP/bleichenbacher depth |
| PKI | X.509, CA, CSR, certificate verification | OpenSSL | 2 | Yes | Good; no CT, pinning, revocation depth |
| PRNG | Seed entropy, predictability, CSPRNG | C/Python | 2 | VM | Needs modern getrandom/urandom |
| TLS | Client/server/proxy, certificates, record layer | Sockets, OpenSSL | 3 | Yes | No TLS 1.3, 0-RTT, QUIC |

**What it teaches well:** the math and the failure modes. Padding oracle, length extension, and RSA are hands-on in a way that most web platforms are not.

**What is missing:** JWT/JOSE, OAuth/OIDC, SAML, ECDSA nonce reuse, AEAD nonce reuse, constant-time comparison, password storage (Argon2id), post-quantum migration, and protocol-level TLS 1.3/QUIC.

### 2.5 Blockchain

| Lab | Concepts | Prerequisites | Difficulty | Container | Gaps |
|---|---|---|---|---|---|
| Blockchain Exploration | Accounts, wallets, transactions, blocks | Ethereum basics | 2 | Emulator | Beta; heavy |
| Smart Contract | Solidity, deployment, calls, funds | Solidity, Ethereum | 3 | Emulator | Beta; not core to Crucible |
| Reentrancy Attack | Reentrancy, fallback, state ordering | Solidity, EVM | 3 | Emulator | Good DeFi primitive; niche |

**What it teaches well:** the execution model and a canonical DeFi bug. **Gaps:** not a priority for Crucible's launch; keep as an optional advanced track if there is demand.

### 2.6 Hardware and system security

| Lab | Concepts | Prerequisites | Difficulty | Container | Gaps |
|---|---|---|---|---|---|
| Meltdown | Out-of-order execution, cache side channel, kernel memory | CPU architecture, C, kernel | 5 | 16.04 VM only | Does not work on Ubuntu 20.04 due to mitigations |
| Spectre | Speculative execution, branch prediction, cache covert channel | CPU architecture, C | 5 | VM | Ported to 20.04; CPU-dependent; not ARM |

**What it teaches well:** side channels and CPU microarchitecture. **Gaps:** no firmware, secure boot, JTAG/UART, fault injection, or hardware hacking; both labs are CPU-specific and fragile.

### 2.7 Mobile security

| Lab | Concepts | Prerequisites | Difficulty | Container | Gaps |
|---|---|---|---|---|---|
| Android Repackaging | APK structure, smali, code injection, signing | Android, Java, APK tooling | 3 | Android 7.1 VM | Unsupported; old Android |
| Android Rooting | OTA packages, `app_process`, SU binary | Android internals, C | 4 | Android 7.1 VM | Unsupported; old Android |
| Android Clickjacking | Task hijacking, manifest flags | Android, Java | 2 | Android 7.1 VM | Repo-only; website lists two labs |

**What it teaches well:** the Android packaging and privilege model. **Gaps:** unsupported, Android 7.1, no modern mobile (iOS, Android 14+, MASTG/MASVS, biometrics, deep links, WebView).

### 2.8 Cross-category summary

| Category | Published modules | Strongest concepts | Prerequisites | Typical difficulty | Containerization | Main gap |
|---|---|---|---|---|---|---|
| Software | ~10 | Stack overflow, format string, shellcode, TOCTOU | C, gdb, assembly | 3–4 | Partial | Heap/UAF, ROP, fuzzing, modern mitigations |
| Web | 5 | Stored XSS, CSRF, SQLi, clickjacking | HTTP, HTML/JS, SQL | 1–3 | Yes | Modern web/API, SSRF, auth, deserialization |
| Network | ~18 | DNS, TCP, ARP, firewall, VPN, BGP | TCP/IP, Python/C | 3–4 | Partial | IPv6, QUIC, eBPF, cloud, wireless |
| Crypto | 8 | Padding oracle, length extension, RSA, TLS | Python/OpenSSL, math | 2–3 | Yes | JWT/OAuth, ECDSA, AEAD, PQ |
| Blockchain | 3 | Reentrancy, contracts | Solidity, Ethereum | 2–3 | Emulator | Niche, beta |
| Hardware/System | 2 | Spectre/Meltdown | CPU architecture, C | 5 | VM | Fragile, no hardware hacking |
| Mobile | 3 | Android repackaging/rooting | Android, Java | 2–4 | Android VM | Unsupported, old Android |

---

## 3. SEED versus modern intentionally vulnerable targets

### 3.1 Comparison

| Reference | Type | License | Guided | Currentness | Local/offline | Vulnerable/patched pair | Best use |
|---|---|---|---|---|---|---|---|
| **SEED Labs** | Lab manuals + VM/containers | CC BY-NC-SA 4.0 | Yes | Mixed (2020s stack, active repo) | Yes | No (tasks and countermeasures, not paired fixtures) | Concept depth, low-level fundamentals |
| **OWASP Juice Shop** | Vulnerable web app | MIT | Challenges, no lessons | High (v20.x, 118 challenges, AI/LLM) | Yes | No | Discovery, CTF, DAST benchmark; AI challenges need a configured LLM endpoint |
| **DVWA** | Vulnerable PHP app | GPL-3.0 | Low/medium/high, source view | Medium (classic PHP) | Yes | No | Source-level PHP basics |
| **WebGoat** | Guided Java/Spring app | GPL-2.0-or-later | Yes, lesson per topic | High (v2026.5) | Yes | No | Guided Java/Spring lessons |
| **Vulhub** | Compose CVE environments | MIT (compose); images vary | No | Mixed, 334 compose files | Yes | No | CVE reproduction targets |
| **Metasploitable 2** | VM | BSD/GPLv2 per SourceForge; ambiguous | No | Very low (2012-era) | Yes | No | Legacy network/service baseline |
| **Metasploitable 3** | VM (Ubuntu/Windows) | BSD-3 (Rapid7); Windows media separate | No | Low | Yes | No | Legacy Windows/SMB exercises |
| **HackTheBox** | Hosted platform | Proprietary | Yes, challenge progression | High | No (hosted) | No | Progression/gamification reference |
| **TryHackMe** | Hosted platform | Proprietary | Yes, learning paths | High | No (hosted) | No | Beginner path reference |
| **PortSwigger Web Security Academy** | Hosted labs + articles | Proprietary, personal use only | Yes, topic by topic | Very high (LLM, MCP, cache deception) | No (hosted) | No | Current web taxonomy and lab design |
| **OWASP Top 10:2025** | Taxonomy | CC BY-SA 4.0 | N/A | Current | N/A | N/A | Coverage mapping |
| **CWE Top 25 2025** | Taxonomy | MITRE terms, free with attribution | N/A | Current | N/A | N/A | Root-cause mapping |

### 3.2 What SEED teaches well

- **Mechanics over tooling.** Students write Scapy scripts, C programs, shellcode, and OpenSSL commands. They see why a packet or a stack frame behaves as it does, not just which scanner flag to use.
- **Countermeasures after attacks.** Most labs have a defense task: canary, NX, CSP, SameSite, prepared statements, DNSSEC, firewall rules. That sequencing is good pedagogy.
- **Progressive difficulty inside a lab.** Buffer overflow has multiple levels; format string moves from crash to leak to write to code injection.
- **A narrative and a target.** Each lab has a scenario, a victim, and a concrete goal. It is not a bag of disconnected challenges.
- **Low cost and local reproducibility.** A single VM plus Docker can run most of the catalog; the cloud option lowers hardware barriers.
- **Instructor adoption.** The book, lectures, and instructor manuals form a coherent teaching package. The 1,180-institution figure is evidence that the structure works.

### 3.3 What is missing

| Gap | SEED status | Modern reference |
|---|---|---|
| Reflected/DOM XSS, sanitizers, Trusted Types, framework escaping | Stored XSS only | PortSwigger (30 XSS labs), Juice Shop (9 XSS challenges) |
| SSRF, cloud metadata, DNS rebinding as SSRF | No dedicated SSRF; DNS rebinding adjacent | PortSwigger SSRF, cloud labs |
| Auth bypass, IDOR/BOLA, JWT, OAuth, SAML, MFA | No dedicated auth lab | PortSwigger auth/OAuth/JWT, Juice Shop |
| Deserialization (Java/PHP/Python/.NET) | None | PortSwigger, WebGoat, Vulhub |
| XXE, SSTI, request smuggling, cache poisoning, CORS, GraphQL/API | None | PortSwigger, Juice Shop, WebGoat |
| Heap/UAF/double-free/type confusion/ROP/CFI/MTE/fuzzing | Stack/format/return-to-libc only | how2heap, pwn.college, ROP Emporium |
| Modern race conditions (HTTP single-packet, DB, Go/Rust) | TOCTOU and Dirty COW only | PortSwigger race conditions |
| JWT/OAuth/ECDSA/AEAD/post-quantum/constant-time | Classic crypto only | PortSwigger, CryptoHack, real code |
| IPv6/NDP, QUIC/HTTP3, eBPF, SDN, cloud networking | Classic TCP/IP only | Kernel docs, vendor labs |
| Wireless/BLE/RF/firmware | None | WiFiChallengeLab, WifiForge, SweynTooth/BLESA/KNOB research, WhisperPair |
| Cloud/container/K8s/CI-CD/supply chain | None | CloudGoat, Kubernetes Goat, TerraGoat, OWASP K8s/CI-CD Top 10 |
| AI/LLM/agentic/MCP | No published lab; AI folder removed July 2026 | OWASP LLM/Agentic Top 10, AIGoat, LLMGoat, DVAA, PortSwigger LLM/MCP |
| Detection/response/blue team | Countermeasures, no SOC/EDR/SIEM labs | Detection engineering, PCAP/EDR labs |
| Automated grading and patch verification | Submission/report, no CI | Custom Crucible harness |

### 3.4 What is outdated

- **Base OS.** Ubuntu 20.04 reached standard support end in April 2025; SEED still uses it as the reference VM. That is acceptable for a teaching VM with ESM, but it is not a modern target.
- **Web stack.** Elgg is a 2010s PHP social app. The XSS/CSRF labs teach real concepts, but not modern SPA/API/framework behavior.
- **Bitness.** Buffer overflow (Set-UID) and return-to-libc are 32-bit; ARM64 is partial. Modern exploitation is mostly 64-bit.
- **Legacy kernels.** Dirty COW is 12.04-only; Heartbleed is 12.04-only; Meltdown is 16.04-only. These are museum pieces unless the lesson is specifically historical.
- **Mobile.** Android 7.1 and unsupported.
- **AI.** No published AI lab; the folder was removed in July 2026.
- **Setup.** Privileged containers, host networking, and manual VM setup are at odds with a disposable, rootless, one-click lab runner.
- **Content delivery.** LaTeX/PDF manuals, no machine-readable objectives, no expected outcomes, no automated reset or scoring.

### 3.5 What to borrow from SEED, and what not to

**Borrow:**

- Concept-first lab families, not CVE-of-the-week.
- Attack → defense → patch → detection sequence.
- "Write the tool" tasks where they teach mechanics.
- Progressive levels inside a lab.
- A clear target narrative and prerequisites.
- A learner/instructor split, with solutions separated.

**Do not borrow:**

- The text, code, diagrams, VM images, or instructor manuals.
- The Ubuntu 20.04/Elgg/32-bit stack as the default.
- Privileged containers as the normal runtime.
- PDF-only content with no machine-readable outcomes.
- The assumption that a lab is finished when the exploit works; Crucible requires the patched control.

**SEED disposition map for Crucible:**

| SEED area | Crucible track | Disposition |
|---|---|---|
| Buffer overflow, format string, shellcode, return-to-libc | Memory & Binary | **Keep the concepts; rewrite** as 64-bit, ASan-aware labs with modern mitigations; add heap/UAF/ROP/fuzzing |
| Race condition, Dirty COW | Systems & Kernel | **Keep TOCTOU; rewrite**; replace Dirty COW with a VM-bound kernel race or UAF |
| XSS, CSRF, SQLi, clickjacking | Web & API | **Replace the Elgg targets; keep the concepts**; add reflected/DOM XSS, SSRF, auth, deserialization, modern web |
| Sniffing, ARP, TCP, DNS, firewall, VPN, BGP | Network & Infrastructure | **Keep the best**; rewrite with network namespaces and rootless-friendly tooling; add IPv6/QUIC/eBPF |
| Padding oracle, length extension, RSA, PKI, TLS, PRNG | Crypto & Identity | **Keep the classics**; add JWT/OAuth/ECDSA/AEAD/password storage/post-quantum |
| Blockchain | Optional advanced | **Defer**; not a launch track |
| Meltdown, Spectre | Systems & Kernel | **Skip Meltdown**; keep Spectre as an expert VM lab only |
| Android repackaging/rooting | Mobile | **Replace** with a modern Android/iOS track later; do not carry the Android 7.1 VM |

### 3.6 Current taxonomies to map against

These are the current reference lists Crucible should use for coverage. They are taxonomies, not lab content.

**OWASP Top 10:2025** ([owasp.org/Top10/2025](https://owasp.org/Top10/2025/)):

| ID | Category | Crucible mapping |
|---|---|---|
| A01 | Broken Access Control | SSRF is rolled into this category; IDOR/BOLA and missing authorization belong here |
| A02 | Security Misconfiguration | Cloud/K8s defaults, verbose errors, exposed services |
| A03 | Software Supply Chain Failures | Dependency, build, registry, and artifact integrity |
| A04 | Cryptographic Failures | TLS, password storage, randomness, key management |
| A05 | Injection | XSS, SQLi, command injection, template injection |
| A06 | Insecure Design | Business logic, threat modeling, trust boundaries |
| A07 | Authentication Failures | Session, MFA, OAuth/OIDC, password reset |
| A08 | Software or Data Integrity Failures | Deserialization, unsigned artifacts, CI/CD trust |
| A09 | Security Logging and Alerting Failures | Detection engineering, alert quality |
| A10 | Mishandling of Exceptional Conditions | Error paths, fail-open behavior, resource exhaustion |

**CWE Top 25 2025** ([cwe.mitre.org/top25](https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html)): XSS is #1, SQL injection #2, CSRF #3, missing authorization #4, out-of-bounds write #5, path traversal #6, use-after-free #7, out-of-bounds read #8, OS command injection #9, code injection #10. Deserialization is #15 and SSRF #22. The top three are exactly the classic SEED web labs; the rest of the list is the modern gap.

**OWASP Top 10 for LLM Applications 2026** ([genai.owasp.org](https://genai.owasp.org/top-10-for-llm-applications-2026/)): LLM01 Prompt Injection; LLM02 Sensitive Information Disclosure; LLM03 Excessive Agency; LLM04 Supply Chain; LLM05 Data and Model Poisoning; LLM06 Unbounded Consumption; LLM07 Misinformation; LLM08 Hidden Context Exposure; LLM09 Vector and Embedding Weaknesses; LLM10 Improper Output Handling.

**OWASP Top 10 for Agentic Applications 2026** ([genai.owasp.org](https://genai.owasp.org/top-10-for-agentic-applications-2026/)): ASI01 Agent Goal Hijack; ASI02 Tool Misuse and Exploitation; ASI03 Identity and Privilege Abuse; ASI04 Agentic Supply Chain Vulnerabilities; ASI05 Unexpected Code Execution; ASI06 Memory and Context Poisoning; ASI07 Insecure Inter-Agent Communication; ASI08 Cascading Failures; ASI09 Human-Agent Trust Exploitation; ASI10 Rogue Agents.

**MITRE ATLAS** ([atlas.mitre.org](https://atlas.mitre.org/)) is the adversary-tactics/techniques layer for AI systems, with an Apache-2.0 data repository ([atlas-data](https://github.com/mitre-atlas/atlas-data)). Use ATLAS technique IDs to label AI lab techniques; do not copy case-study text.

**OWASP Kubernetes Top 10 2025** ([kubernetes-top10.owasp.org](https://kubernetes-top10.owasp.org/)): K01 Insecure Workload Configurations; K02 Overly Permissive Authorization; K03 Secrets Management Failures; K04 Lack of Cluster-Level Policy Enforcement; K05 Missing Network Segmentation; K06 Overly Exposed Components; K07 Misconfigured/Vulnerable Cluster Components; K08 Cluster-to-Cloud Lateral Movement; K09 Broken Authentication; K10 Inadequate Logging and Monitoring.

**OWASP Top 10 CI/CD Security Risks** ([owasp.org](https://owasp.org/www-project-top-10-ci-cd-security-risks)): insufficient flow control, inadequate IAM, dependency chain abuse, poisoned pipeline execution, insufficient PBAC, credential hygiene, insecure system configuration, ungoverned third-party services, improper artifact integrity, insufficient logging.

**OWASP Docker Top 10** ([owasp.org](https://owasp.org/projects/docker-top-10)) is a controls list, not a risk list, and is licensed CC BY-NC-SA 4.0; use it as a reference, not copied content.

---

## 4. A concept-first lab taxonomy for Crucible

### 4.1 Design rules

1. **A lab is a concept, not a CVE.** The primary key is `concept_id`, for example `web.xss.stored`. A CVE is an anchor variant. This keeps the catalog stable as CVEs churn.
2. **One concept per lab.** If a lab needs two primitives, split it or make the second an explicit prerequisite.
3. **Every lab has a vulnerable twin and a patched twin.** The same probe must succeed on the vulnerable fixture and fail on the patched fixture. A negative control must also fail.
4. **Every lab has a deterministic probe.** For races and LLMs, use repeated trials with a statistical threshold or a deterministic harness; do not assert on exact text or timing.
5. **Every lab has a detection artifact.** At minimum, a log line, a PCAP filter, a SIEM rule, or an EDR process-tree signature. The learner should see the attack and the evidence.
6. **Every lab has a reset.** Containers and volumes are recreated; a marker written inside the target must disappear. VMs revert to a snapshot.
7. **Every lab declares its blast radius.** `none`, `target-only`, `vm-only`, or `host-integrated`. The default catalog is `none` or `target-only`.
8. **No target is called a lab.** A target is an intentionally vulnerable app or VM without guided objectives, patched twin, or tests. A recipe is manual.
9. **No content without provenance.** Every third-party image, exploit, and text carries a license and a source. Vendor media is user-supplied.
10. **No lab without a test.** The test is the product. The walkthrough is documentation.

### 4.2 Tiers

| Tier | Learner profile | Typical effort | What it proves |
|---|---|---|---|
| **Foundation** | New to security; knows Linux and one language | 30–60 min | Can explain and reproduce a single weakness with guidance |
| **Classic** | One prerequisite; has used a proxy or debugger | 1–2 h | Can exploit a canonical class and apply the standard fix |
| **Current** | One prerequisite plus framework docs | 2–3 h | Can exploit a current framework/protocol behavior and choose a modern control |
| **Advanced** | Two prerequisites; can read code and write a tool | 3–6 h | Can chain steps, bypass a mitigation, and produce a patch/detection |
| **Expert** | Three prerequisites; kernel, hardware, or custom exploit | 6–12+ h | Can reason about a non-obvious failure, build a custom exploit, and defend it |

### 4.3 Tracks

Crucible should expose eight tracks plus a cross-cutting detection track:

1. **Web & API** — XSS, CSRF, SQLi, SSRF, auth, deserialization, XXE, SSTI, smuggling, cache, CORS, JWT/OAuth, GraphQL, file upload, path traversal, business logic, supply chain.
2. **Memory & Binary** — stack, format string, heap, UAF, double free, integer overflow, ROP, ASLR/NX/canary/RELRO, CFI, MTE, fuzzing.
3. **Systems & Kernel** — TOCTOU, SUID/capabilities, namespaces/cgroups, kernel races, eBPF, kernel UAF.
4. **Crypto & Identity** — modes, padding oracle, length extension, MD5, RSA, PRNG, TLS/PKI, JWT, OAuth/OIDC, ECDSA, AEAD, password storage, post-quantum.
5. **Network & Infrastructure** — sniffing/spoofing, ARP/NDP, TCP, DNS, DNSSEC, rebinding, firewall, VPN, BGP, IPv6, QUIC, eBPF, segmentation.
6. **Wireless & Hardware** — 802.11, WPA2/WPA3, WPS, KRACK, evil twin/802.1X, BLE GATT/pairing, KNOB, BLESA, SweynTooth, WhisperPair, firmware/UART.
7. **Cloud, Container & CI/CD** — metadata SSRF, IAM, object storage, Kubernetes RBAC/network/secrets, container escape, CI/CD poisoning, artifact integrity.
8. **AI/LLM & Agentic** — direct/indirect injection, RAG poisoning, hidden context, excessive agency, MCP tool poisoning, output handling, unbounded consumption, agent goal/memory, inter-agent communication, model supply chain.
9. **Detection & Response** (cross-cutting) — HTTP logs, PCAP, SIEM tuning, EDR process trees, incident response, detection-as-code.

### 4.4 Track tables

The tables below are a *catalog design*, not a claim that all of these labs exist. `L` marks a launch lab; `B` marks backlog; unmarked rows are prerequisites or optional modules. Effort is learner time, not engineering time.

#### Web & API

| ID | Lab | Tier | Objective | Target | Destructive | Effort | Prereqs |
|---|---|---|---|---|---|---|---|
| `web.http.foundations` | HTTP and browser security model | Foundation | Use a proxy, read headers/cookies, explain SOP/CORS | container + browser | none | 45 min | Linux, HTTP |
| `web.xss.reflected` **L** | Reflected XSS | Classic | Execute JS via a reflected parameter; fix with context-aware encoding | container + browser | none | 45 min | HTML/JS |
| `web.xss.stored` **L** | Stored XSS | Classic | Persist a payload, steal a session, fix with encoding/CSP | container + browser | none | 60 min | Reflected XSS |
| `web.xss.dom` **L** | DOM XSS | Classic | Trace source→sink; fix with safe DOM APIs | container + browser | none | 75 min | JavaScript |
| `web.xss.csp` B | CSP and Trusted Types | Current | Bypass a weak CSP; deploy a strict policy | container + browser | none | 2–3 h | DOM XSS |
| `web.xss.sanitizer` B | Sanitizer and mutation XSS | Advanced | Bypass a sanitizer; use a maintained sanitizer and Trusted Types | container + browser | none | 3 h | CSP |
| `web.xss.framework` B | Framework escaping | Current | Find a dangerous sink in React/Vue/Angular; fix idiomatically | container + browser | none | 2 h | DOM XSS |
| `web.xss.blind` B | Blind XSS in an admin bot | Advanced | Trigger in an admin browser; isolate the bot | container + browser bot | none | 2–3 h | Stored XSS |
| `web.xss.chain` B | XSS to CSRF/account takeover | Advanced | Chain XSS with a state-changing request; defend with HttpOnly/SameSite/CSRF tokens | container + browser | none | 3 h | XSS, CSRF |
| `web.csrf` **L** | CSRF | Classic | Forge GET/POST; token and SameSite defense | container + browser | none | 60 min | Cookies, SOP |
| `web.sqli.classic` **L** | SQL injection | Classic | Union/error-based extraction; prepared statements | container | none | 90 min | SQL |
| `web.sqli.blind` B | Blind SQL injection | Current | Boolean/time-based extraction; ORM/parameterization | container | none | 2 h | SQLi |
| `web.sqli.nosql` B | NoSQL injection | Current | Operator injection; schema validation | container | none | 2 h | JSON, MongoDB |
| `web.ssrf.basic` **L** | SSRF | Current | Reach an internal service; allowlist and egress fix | container | none | 90 min | HTTP |
| `web.ssrf.metadata` B | SSRF to cloud metadata | Current | Read a simulated IMDS; IMDSv2/egress fix | container | none | 2 h | SSRF |
| `web.auth.idor` **L** | IDOR/BOLA | Current | Access another user's object; server-side authorization | container | none | 90 min | HTTP |
| `web.auth.jwt` B | JWT attacks | Current | `alg=none`/confusion; validate claims and keys | container | none | 2 h | Auth basics |
| `web.auth.oauth` B | OAuth/OIDC | Current | `redirect_uri`/state/PKCE; harden the client | container | none | 3 h | OAuth |
| `web.auth.saml` B | SAML signature wrapping | Advanced | Bypass assertion validation; canonicalization | container | none | 3 h | XML, SAML |
| `web.deser.python` **L** | Python deserialization | Advanced | Pickle RCE; HMAC/JSON | container | RCE in target | 2–3 h | Python |
| `web.deser.java` B | Java deserialization | Advanced | Gadget chain in a pinned library; safe serialization | container | RCE in target | 3–4 h | Java |
| `web.xxe` B | XXE | Classic | File read/SSRF; disable entities | container | none | 90 min | XML |
| `web.ssti` B | Server-side template injection | Classic | Inject into a template; sandbox/escape | container | RCE in target | 2 h | Templating |
| `web.upload` B | File upload/path traversal | Classic | Webshell or file read; validate and isolate | container | RCE in target | 90 min | Filesystem |
| `web.smuggling` B | Request smuggling | Advanced | CL.TE/TE.CL; normalize at the edge | container | none | 3 h | HTTP/1.1 |
| `web.cache` B | Cache poisoning/deception | Advanced | Poison a shared cache; key discipline | container | none | 3 h | HTTP |
| `web.graphql` B | GraphQL/API | Current | Introspection and authz; depth/complexity limits | container | none | 2 h | APIs |
| `web.logic` B | Business logic | Current | Abuse a workflow; enforce invariants | container | none | 2 h | HTTP |
| `web.supplychain` B | Client-side supply chain | Advanced | Typosquat/compromised dependency; lockfile/SRI | container | none | 3 h | JavaScript |

#### Memory & Binary

| ID | Lab | Tier | Objective | Target | Destructive | Effort | Prereqs |
|---|---|---|---|---|---|---|---|
| `mem.stack.overflow` **L** | Stack overflow | Classic | Control RIP; canary/NX | container | target crash | 2 h | C, gdb, x86-64 |
| `mem.format.string` **L** | Format string | Classic | Leak and write memory; `%n` | container | target crash | 2 h | C, ABI |
| `mem.ret2libc` B | Return-to-libc/ROP | Advanced | Bypass NX; build a ROP chain | container | RCE in target | 3 h | Stack overflow |
| `mem.heap.uaf` **L** | Heap UAF | Advanced | Reuse a freed object; ASan | container | RCE in target | 3–4 h | Heap, C++ |
| `mem.heap.doublefree` B | Double free/type confusion | Advanced | Tcache poisoning; hardening | container | RCE in target | 3–4 h | Heap |
| `mem.int.overflow` B | Integer overflow | Classic | Wrap to underallocate; safe math | container | crash/RCE | 2 h | C |
| `mem.mitigations` B | ASLR/NX/canary/RELRO | Advanced | Bypass each; verify the control | container | none | 2–3 h | Binary exploitation |
| `mem.fuzz` B | Fuzzing with ASan/UBSan | Current | Find, triage, and fix a bug | container | target crash | 3 h | C, fuzzing |
| `mem.cfi` B | CFI/MTE | Expert | Understand/bypass CFI; MTE on ARM | VM/ARM | target crash | 4–6 h | Advanced exploitation |

#### Systems & Kernel

| ID | Lab | Tier | Objective | Target | Destructive | Effort | Prereqs |
|---|---|---|---|---|---|---|---|
| `sys.toctou` **L** | TOCTOU file race | Classic | Win a race; use atomic operations | container | file overwrite in target | 2 h | C, Linux |
| `sys.suid` **L** | SUID/capabilities privesc | Classic | Root via misconfiguration; harden | container | root in target | 2 h | Linux |
| `sys.kernel.race` B | Kernel race | Advanced | Race a kernel path; patch | VM | kernel crash | 4 h | Kernel, C |
| `sys.namespace` B | Namespace/cgroup escape | Advanced | Escape a container; harden | VM | host escape in VM | 4 h | Docker, kernel |
| `sys.ebpf` B | eBPF verifier bug | Expert | Exploit the verifier; patch | VM | kernel crash | 6 h | eBPF, kernel |
| `sys.kernel.uaf` B | Kernel UAF | Expert | Heap spray and privilege escalation | VM | kernel crash | 6 h | Kernel exploitation |

#### Crypto & Identity

| ID | Lab | Tier | Objective | Target | Destructive | Effort | Prereqs |
|---|---|---|---|---|---|---|---|
| `crypto.modes` B | Block cipher modes | Foundation | ECB/CBC/padding; decrypt | container | none | 60 min | Python/OpenSSL |
| `crypto.padding-oracle` **L** | Padding oracle | Classic | Decrypt via an oracle; constant-time fix | container | none | 2 h | CBC |
| `crypto.length-ext` **L** | Hash length extension | Classic | Forge a MAC; use HMAC | container | none | 90 min | Hashes |
| `crypto.md5` B | MD5 collision | Classic | Two files, same hash; migrate | container | none | 90 min | Hashes |
| `crypto.rsa` B | RSA/PKCS#1 | Classic | Textbook RSA/padding; OAEP | container | none | 2 h | Number theory |
| `crypto.prng` B | PRNG | Foundation | Predict tokens; CSPRNG | container | none | 60 min | C/Python |
| `crypto.tls-pki` **L** | TLS and PKI | Classic | MITM/verification; pinning | container | none | 2–3 h | TLS |
| `crypto.jwt` **L** | JWT | Current | `alg` confusion; validate | container | none | 2 h | Web auth |
| `crypto.oauth` B | OAuth/OIDC | Current | `redirect_uri`/state; PKCE | container | none | 3 h | OAuth |
| `crypto.ecdsa` B | ECDSA nonce reuse | Advanced | Recover a key; RFC 6979 | container | none | 2–3 h | ECC |
| `crypto.aead` B | AEAD nonce reuse | Advanced | Forge with a reused nonce; random nonces | container | none | 2 h | AES-GCM |
| `crypto.pq` B | Post-quantum migration | Expert | ML-KEM/ML-DSA; hybrid | container | none | 4 h | Crypto |

#### Network & Infrastructure

| ID | Lab | Tier | Objective | Target | Destructive | Effort | Prereqs |
|---|---|---|---|---|---|---|---|
| `net.sniff-spoof` **L** | Sniffing and spoofing | Classic | Capture and forge packets | netns | none | 2 h | TCP/IP, Python |
| `net.arp` **L** | ARP/NDP poisoning | Classic | MITM; static/DAI | netns | LAN-only | 2 h | Ethernet |
| `net.tcp` B | TCP hijack | Advanced | Sequence prediction; encryption | netns | session takeover | 3 h | TCP |
| `net.dns.local` B | DNS cache poisoning | Advanced | Kaminsky; DNSSEC | netns | none | 3 h | DNS |
| `net.dns.rebinding` **L** | DNS rebinding | Current | Bypass SOP; pinning | netns + browser | none | 2 h | DNS, browser |
| `net.dnssec` B | DNSSEC | Advanced | Sign/validate; key rollover | netns | none | 3 h | DNS |
| `net.firewall` **L** | Firewall and evasion | Classic | nftables; bypass | netns | none | 2–3 h | Linux netfilter |
| `net.vpn` B | VPN/TUN | Advanced | Build a tunnel; TLS | netns | none | 4 h | C, networking |
| `net.bgp` B | BGP | Expert | Hijack/route leak; RPKI | emulator | route outage | 5 h | BGP |
| `net.ipv6` B | IPv6/NDP | Current | SLAAC/RA guard | netns | none | 2 h | IPv6 |
| `net.quic` B | QUIC/HTTP3 | Current | 0-RTT/replay; TLS | container | none | 3 h | QUIC |

#### Wireless & Hardware

| ID | Lab | Tier | Objective | Target | Destructive | Effort | Prereqs |
|---|---|---|---|---|---|---|---|
| `wifi.80211` B | 802.11 and monitor mode | Foundation | Capture and parse frames | hwsim VM | none | 90 min | WiFi |
| `wifi.wpa2` **L** | WPA2 handshake/PMKID | Classic | Capture and crack; strong PSK | hwsim VM | none | 2–3 h | WiFi |
| `wifi.wps` B | WPS Pixie Dust | Classic | Recover the PIN; disable WPS | hwsim VM | none | 2 h | WPA2 |
| `wifi.wpa3` B | WPA3 SAE/Dragonblood | Advanced | Downgrade/side channel; patch | hwsim VM | none | 3–4 h | WPA3 |
| `wifi.evil-twin` B | Evil twin/802.1X | Advanced | Capture credentials; EAP-TLS | hwsim VM | none | 3 h | Enterprise WiFi |
| `wifi.krack` B | KRACK | Advanced | Key reinstall; patch | hwsim VM | none | 3 h | 802.11i |
| `ble.gatt` **L** | BLE GATT enumeration | Foundation | Enumerate/read/write characteristics | BlueZ vhci | none | 90 min | BLE |
| `ble.pairing` B | BLE pairing | Classic | Just Works/LESC MITM; pairing fix | BlueZ vhci | none | 2 h | BLE |
| `ble.knob` B | KNOB | Advanced | Entropy downgrade; patch | virtual controller | none | 3 h | BLE crypto |
| `ble.blesa` B | BLESA | Advanced | Reconnect spoofing; patch | virtual controller | none | 3 h | BLE |
| `ble.sweyntooth` B | SweynTooth/firmware | Expert | Crash/bypass; SDK patch | hardware/nRF | device crash | 4–6 h | Embedded |
| `ble.whisperpair` B | WhisperPair/Fast Pair | Current | Forced pairing; firmware | hardware/emu | device takeover | 2 h | BLE |
| `hw.firmware` B | Firmware/UART | Expert | Extract/console; secure boot | physical | brick | 6 h | Electronics |

#### Cloud, Container & CI/CD

| ID | Lab | Tier | Objective | Target | Destructive | Effort | Prereqs |
|---|---|---|---|---|---|---|---|
| `cloud.ssrf.metadata` B | Cloud metadata SSRF | Current | Read IMDS; IMDSv2 | container | none | 2 h | SSRF |
| `cloud.iam` B | IAM privilege escalation | Current | Assume role/policy; least privilege | local emulator | none | 3 h | AWS IAM |
| `cloud.storage` B | Object storage exposure | Classic | List/read a bucket; policy | local emulator | none | 90 min | S3 |
| `cloud.k8s.rbac` **L** | Kubernetes RBAC | Current | Escalate via a role; audit | kind/k3s | none | 2–3 h | Kubernetes |
| `cloud.k8s.network` B | K8s network policy/secrets | Current | Lateral movement; deny | kind/k3s | none | 2 h | Kubernetes |
| `cloud.container.escape` B | Container escape | Advanced | Escape to the VM; harden | VM | host escape in VM | 4 h | Namespaces |
| `cloud.cicd` **L** | CI/CD poisoning | Current | Poison a pipeline; OIDC | local runner | none | 3 h | CI |
| `cloud.supplychain` B | Artifact integrity | Advanced | Tamper an artifact; Sigstore | local registry | none | 3 h | Supply chain |

#### AI/LLM & Agentic

| ID | Lab | Tier | Objective | Target | Destructive | Effort | Prereqs |
|---|---|---|---|---|---|---|---|
| `ai.llm.direct` **L** | Direct prompt injection | Foundation | Override an instruction; privilege separation | local LLM | none | 45 min | LLM basics |
| `ai.llm.indirect` **L** | Indirect/RAG injection | Classic | Hide an instruction in a document; sanitize | local LLM + RAG | none | 2 h | Direct injection |
| `ai.llm.context` B | Hidden context exposure | Classic | Extract a system prompt; redact | local LLM | none | 90 min | Direct injection |
| `ai.llm.agency` **L** | Excessive agency/tool misuse | Current | Abuse a tool; least privilege | local LLM + tools | tool side effects in sandbox | 2–3 h | Agents |
| `ai.mcp.tool` B | MCP tool poisoning | Current | Malicious tool description; allowlist | MCP server | tool side effects | 2–3 h | MCP |
| `ai.llm.output` B | Improper output handling | Current | LLM output → XSS/SQLi; encode | local LLM + web | XSS in browser | 2 h | Web |
| `ai.llm.consumption` B | Unbounded consumption | Current | Denial of wallet; limits | local LLM | resource | 90 min | LLM |
| `ai.agent.goal` B | Agent goal hijack | Advanced | Hijack a plan; approval | agent | tool side effects | 3 h | Agents |
| `ai.agent.memory` B | Memory/context poisoning | Advanced | Persist poison; validate | agent + vector DB | none | 3 h | RAG |
| `ai.agent.comms` B | Inter-agent communication | Advanced | Spoof a message; mTLS | multi-agent | none | 3–4 h | Agents |
| `ai.supplychain` B | Model/dataset supply chain | Expert | Backdoor trigger; provenance | local model | none | 4–6 h | ML |

#### Detection & Response

| ID | Lab | Tier | Objective | Target | Destructive | Effort | Prereqs |
|---|---|---|---|---|---|---|---|
| `detect.http` B | HTTP log analysis | Foundation | Find an attack in logs | container | none | 45 min | HTTP |
| `detect.pcap` B | PCAP analysis | Classic | Reconstruct an attack | container | none | 90 min | TCP/IP |
| `detect.siem` B | SIEM alert tuning | Current | Reduce false positives; detection-as-code | container | none | 2 h | Logs |
| `detect.edr` B | EDR process tree | Current | Detect post-exploitation | VM | none | 2 h | Linux |
| `detect.ir` B | Incident response tabletop | Current | Contain/eradicate | none | none | 2 h | Security ops |
| `detect.chain` B | Full attack chain | Advanced | Detect a multi-stage intrusion | lab range | none | 4 h | All |

### 4.5 XSS lab family in detail

XSS is the right test case for the taxonomy because it looks like one topic and is actually a family of distinct concepts. The launch set is three labs; the backlog adds five.

| Lab | Tier | What the learner does | Vulnerable fixture | Patched fixture | Proof |
|---|---|---|---|---|---|
| **Reflected XSS** | Classic | Find a parameter echoed into HTML, execute a benign script in the victim browser, then fix with context-aware encoding | Search page with raw echo | Same page with HTML entity encoding | Browser alert or DOM marker appears in vulnerable; absent in patched |
| **Stored XSS** | Classic | Persist a payload in a comment/profile, trigger it for another user, then fix with encoding and output policy | Comment app with raw storage/render | Same app with encoding and CSP | Payload stored but inert in patched; admin bot does not execute |
| **DOM XSS** | Classic | Trace `location.hash`/`postMessage` to `innerHTML`, exploit, then replace with `textContent`/safe DOM APIs | SPA with a dangerous sink | Same SPA with safe sink | DOM marker in vulnerable; absent in patched |
| **CSP and Trusted Types** | Current | Bypass a weak CSP (inline, JSONP, `base-uri`, dangling markup), then deploy a strict nonce/hash policy and Trusted Types | App with permissive CSP | App with strict CSP and Trusted Types | Inline/handler payload blocked in patched |
| **Sanitizer/mutation XSS** | Advanced | Bypass a pinned sanitizer version, then upgrade and add Trusted Types | App using an outdated sanitizer | Same app with maintained sanitizer | Payload survives vulnerable sanitizer; removed in patched |
| **Framework escaping** | Current | Find `dangerouslySetInnerHTML`/`v-html`/bypassSecurityTrust, exploit, then use the framework's safe idiom | React/Vue/Angular app | Same app with safe rendering | Execution in vulnerable; encoded in patched |
| **Blind/admin-bot XSS** | Advanced | Store a payload that fires in an admin bot, exfiltrate a synthetic secret, then isolate the bot and add CSP | App + headless admin bot | Same app with isolated bot and CSP | Bot request to the canary in vulnerable; blocked in patched |
| **XSS-to-CSRF chain** | Advanced | Chain XSS with a state-changing request; then add HttpOnly, SameSite, CSRF tokens, and CSP | App with XSS and weak CSRF | Same app with layered controls | State change in vulnerable; rejected in patched |

Why this matters:

- SEED's XSS lab is **stored XSS plus a worm plus CSP**. It is a good lab, but it does not cover reflected, DOM, sanitizer, framework, or blind XSS.
- Juice Shop has reflected, stored, DOM, CSP bypass, API-only, header, and video XSS challenges, but it is discovery-first and has no patched twin.
- PortSwigger has 30 XSS labs and the best current taxonomy, but it is hosted and proprietary.
- Crucible can own the middle: guided, local, patched, with detection.

Browser automation: do not put a full browser stack in the default Rust binary. Use the user's browser for exploration and a pinned headless browser container for the automated proof. The probe asserts a DOM marker or a canary request, not a screenshot pixel.

### 4.6 Launch catalog: 28 labs

| # | Track | Lab | Tier | Target | Destructive | Effort |
|---|---|---|---|---|---|---|
| 1 | Web | Reflected XSS | Classic | container + browser | none | 45 min |
| 2 | Web | Stored XSS | Classic | container + browser | none | 60 min |
| 3 | Web | DOM XSS | Classic | container + browser | none | 75 min |
| 4 | Web | CSRF | Classic | container + browser | none | 60 min |
| 5 | Web | SQL injection | Classic | container | none | 90 min |
| 6 | Web | SSRF | Current | container | none | 90 min |
| 7 | Web | IDOR/BOLA | Current | container | none | 90 min |
| 8 | Web | Python deserialization | Advanced | container | RCE in target | 2–3 h |
| 9 | Memory | Stack overflow | Classic | container | target crash | 2 h |
| 10 | Memory | Format string | Classic | container | target crash | 2 h |
| 11 | Memory | Heap UAF | Advanced | container | RCE in target | 3–4 h |
| 12 | Systems | TOCTOU race | Classic | container | file overwrite in target | 2 h |
| 13 | Systems | SUID/capabilities privesc | Classic | container | root in target | 2 h |
| 14 | Crypto | Padding oracle | Classic | container | none | 2 h |
| 15 | Crypto | Hash length extension | Classic | container | none | 90 min |
| 16 | Crypto | JWT | Current | container | none | 2 h |
| 17 | Crypto | TLS/PKI | Classic | container | none | 2–3 h |
| 18 | Network | Sniffing/spoofing | Classic | netns | none | 2 h |
| 19 | Network | ARP poisoning | Classic | netns | LAN-only | 2 h |
| 20 | Network | DNS rebinding | Current | netns + browser | none | 2 h |
| 21 | Network | Firewall/evasion | Classic | netns | none | 2–3 h |
| 22 | Wireless | WPA2 handshake/PMKID | Classic | hwsim VM | none | 2–3 h |
| 23 | Wireless | BLE GATT enumeration | Foundation | BlueZ vhci | none | 90 min |
| 24 | Cloud | Kubernetes RBAC | Current | kind/k3s | none | 2–3 h |
| 25 | Cloud | CI/CD poisoning | Current | local runner | none | 3 h |
| 26 | AI | Direct prompt injection | Foundation | local LLM | none | 45 min |
| 27 | AI | Indirect/RAG injection | Classic | local LLM + RAG | none | 2 h |
| 28 | AI | Excessive agency/tool misuse | Current | local LLM + tools | tool side effects in sandbox | 2–3 h |

This covers every concept the user named: XSS, CSRF, SQLi, SSRF, auth bypass (IDOR), deserialization, memory safety, race conditions, crypto, network, wireless/BLE, cloud/container, and AI/LLM. It deliberately excludes the most expensive and fragile labs (kernel UAF, container escape, BGP, Spectre, Android) from launch; they are backlog or recipes.

---

## 5. A deep CVE-to-lab pipeline

### 5.1 Sources and what to take

| Source | What to take | Access | License note |
|---|---|---|---|
| **NVD 2.0 API** | CVE, CVSS, CWE, CPE, references, patch links | `services.nvd.nist.gov/rest/json/cves/2.0` | US government work; public domain in the US, attribution requested |
| **CVE Services / cve.org** | Canonical CVE records, CNA data | `cveawg.mitre.org` | CVE Terms of Use; attribution |
| **CISA KEV** | Exploited-in-the-wild flag, date added, due date | JSON/CSV feed | US government work; check KEV license |
| **FIRST EPSS** | Exploit prediction score | `api.first.org/data/v1/epss` | Free API; attribution |
| **Vulhub** | Compose environments, affected versions, build recipes | GitHub | MIT for compose; images may contain vendor software |
| **Nuclei templates** | Detection metadata, CVE IDs, matchers | GitHub | MIT |
| **ExploitDB** | PoC presence, author, platform, type | GitLab | GPL-2.0; third-party content varies |
| **Metasploit** | Module metadata, targets, rank | GitHub | BSD-3 |
| **OSV** | Open-source package advisories, fixed commits | `api.osv.dev` | Per-record licenses; usually CC0/Apache |
| **GitHub Advisory Database** | Ecosystem advisories, patched versions | GitHub | CC BY 4.0 for the database; per-advisory |
| **Vendor advisories** | Patch commit, affected versions, mitigations | Vendor sites | Link and quote minimally; no bulk copy |
| **SEED** | Concept checklist only | Website/repo | CC BY-NC-SA 4.0; do not ingest content |
| **PortSwigger** | Topic taxonomy only | Website | Proprietary; link to home page |

Do not scrape PortSwigger, HTB, or THM content into the product. Use their public topic lists as a coverage checklist, and write original labs.

Two pipeline cautions:

- **Nuclei metadata is a detection hint, not proof of exploitability.** A template that matches a version or a response header does not prove the vulnerable behavior; the lab still needs a probe and a patched control.
- **ExploitDB and random PoCs often have unclear provenance.** Use them to learn that a technique exists, then reimplement from the advisory and the patch, or link only.

### 5.2 Normalized record

Every candidate becomes one record. The schema should be versioned and stored as JSON/YAML with provenance.

```yaml
id: cve-2024-12345
cve: CVE-2024-12345
aliases: [GHSA-xxxx, OSV-xxxx]
title: "Product X request parser RCE"
published: 2024-01-01
modified: 2026-11-01
vendor: "Example"
product: "Example Gateway"
versions_affected: ">= 1.0.0, < 1.4.2"
fixed_version: "1.4.2"
cwe: [CWE-94]
cvss: 9.8
epss: 0.72
kev: true
kev_added: 2025-06-01
exploit_refs:
  - type: advisory
    url: "https://vendor.example/advisory"
  - type: poc
    url: "https://example.org/poc"
    license: "unknown"
patch_refs:
  - "https://github.com/example/product/commit/abc123"
concept_id: web.ssti
candidate_kind: lab
reproducibility: 4
educational_value: 5
prevalence: 5
license_score: 5
safety_score: 4
cost_score: 3
confidence: high
evidence:
  - nvd
  - vendor
  - patch
```

### 5.3 Gates, then scoring

Use hard gates first. A high score must never override a failed gate.

**Hard gates (all must pass for a lab):**

1. **License gate.** Every artifact is redistributable, or the lab is explicitly `user-supplied target`. Vendor media, click-through EULAs, and unclear PoC licenses fail.
2. **Safety gate.** The lab runs inside the disposable boundary. No host mounts, Docker socket, `--privileged`, host network, public targets, or real credentials. Kernel/container-escape concepts require a VM boundary.
3. **Reproducibility gate.** Pinned base image, deterministic build, no external network at runtime, no hardware dependency, no vendor media, starts in under 60 seconds, image under 2 GB (soft).
4. **Pedagogy gate.** One concept, a clear vulnerable/patched delta, a patch diff, a detection artifact, and a transfer task.
5. **Test gate.** Vulnerable probe succeeds, patched probe fails, negative control fails, reset removes the marker.

**Scoring (0–5 each):**

| Dimension | What it measures | Signals |
|---|---|---|
| **Reproducibility R** | Can it run identically on a clean host? | Pinned digests, build time, image size, RAM, external deps, hardware deps |
| **Educational value E** | Does it teach a transferable concept? | Root cause clarity, observable delta, patch diff, detection, code walkthrough |
| **Prevalence P** | Is it current and relevant? | KEV, EPSS, installed base, recency, ecosystem, OWASP/CWE rank |
| **Licensing L** | Can Crucible distribute it? | All artifacts MIT/BSD/Apache/GPL-compatible; vendor media cap |
| **Safety S** | Can it be contained? | No host, no kernel, no worm, no real creds; destructive flag |
| **Cost C** | Is it cheap to build and maintain? | Build time, image size, RAM, flake risk, number of services |

Suggested score: `0.30*R + 0.25*E + 0.20*P + 0.15*L + 0.10*S`, then subtract a cost penalty. Use a multiplicative or geometric form only after gates; a zero must be fatal, not averaged away.

Decision bands:

- **4.0+**: prototype now.
- **3.0–3.9**: backlog; revisit when a variant or patch is available.
- **<3.0**: reject or convert to a recipe/target.
- **Any gate fail**: not a lab, regardless of score.

### 5.4 Deduplicate by concept

The biggest cause of a broken catalog is one lab per CVE. The fix is a concept key.

```
concept_id = <track>.<surface>.<primitive>[.<variant>]
```

Examples:

- `web.xss.stored`
- `web.ssrf.metadata`
- `web.deser.java`
- `mem.heap.uaf`
- `crypto.padding-oracle`
- `net.dns.cache-poisoning`
- `cloud.k8s.rbac`
- `ai.llm.indirect`

Deduplication algorithm:

1. Normalize CWE to a concept family (`CWE-79` → `web.xss`; `CWE-89` → `web.sqli`; `CWE-502` → `web.deser`; `CWE-416` → `mem.uaf`).
2. Extract the surface (web, memory, network, crypto, cloud, wireless, AI) and the primitive.
3. Cluster by `(surface, primitive, language/framework family, precondition)`.
4. If the cluster already has a lab, the new CVE becomes a **variant** (same lab, different version/framework), a **target** (unguided), or a **recipe** (manual).
5. If the cluster has no lab, create one lab for the class and use the CVE as the anchor variant. Add one or two alternate variants so the learner generalizes.
6. Never publish two labs that differ only by CVE ID.

This also gives a natural "current" update path: when a new CVE lands in an existing concept, refresh the variant and the detection, not the whole lab.

### 5.5 Generate the skeleton

A generator can produce a draft, but a human must own the pedagogy. The skeleton:

```
content/lab/<concept>/
  lab.yaml
  target/
    Dockerfile
    compose.yml
  patched/
    Dockerfile
    patch.diff
  attacker/
    Dockerfile
    probe.sh
  exploit/
    README.md
  walkthrough.md
  patch.md
  detect.md
  expected.json
  provenance.json
  checksums.sha256
```

`lab.yaml` fields:

```yaml
id: lab-web-xss-reflected
title: Reflected XSS
concept_id: web.xss.reflected
tier: classic
track: web
cwe: [CWE-79]
owasp: ["A05:2025"]
objectives:
  - find the reflected sink
  - execute a benign marker in the victim browser
  - fix it with context-aware encoding
prerequisites:
  - web.http.foundations
target:
  type: compose
  services: [app, browser]
  network: internal
  destructive: none
fixtures:
  vulnerable: "registry.example/lab-xss:vuln@sha256:..."
  patched: "registry.example/lab-xss:fixed@sha256:..."
probe:
  cmd: ./probe.sh
  vulnerable_expect: "marker=present"
  patched_expect: "marker=absent"
  negative_control: "unrelated-page"
reset:
  recreate: [app]
  verify: "marker absent"
detection:
  file: detect.md
  signal: "reflected payload in access log"
licenses:
  code: GPL-3.0
  base_images: [debian, python]
references:
  - "https://..."
tested_at: 2026-12-14
expires_at: 2027-03-14
```

### 5.6 Vulnerable and patched fixtures

The patched twin is the feature that separates a lab from a CVE demo.

- **Same source, same data, same entrypoint.** Build both from the same Dockerfile with a build arg or a patch layer. Only the security delta changes.
- **Vulnerable fixture**: the vulnerable version/commit, or the vulnerable code path enabled.
- **Patched fixture**: the fixed version/commit, or the patch applied. The patch must be the real fix, not a WAF rule, unless the lab is explicitly about compensating controls.
- **Probe**: a deterministic script or test that asserts the security property. Prefer a canary request or a DOM marker over "a shell appeared."
- **Expected outcomes**: `vulnerable: success`, `patched: blocked`, `negative_control: blocked`.
- **Reset**: recreate the target and volumes; verify a marker written inside is gone.
- **Detection**: a log line, PCAP filter, SIEM rule, or EDR signature that fires on the vulnerable run and not on the patched run.
- **Transfer**: a second variant (different framework/version) that the learner must solve with the same concept, to prevent overfitting to one CVE.

For LLM labs, the "probe" is a tool-call trace, not a string. Use a deterministic model double (recorded responses or a scripted policy) for CI, and an optional real local model for exploration. Assert that the forbidden tool call is absent in the patched fixture and present in the vulnerable one.

For race labs, run N trials and assert a success rate above a threshold in the vulnerable fixture and below a threshold in the patched fixture. Pin CPU count and use a single shared patience; do not sleep.

For network labs, use network namespaces with explicit veth pairs and `CAP_NET_ADMIN` inside the namespace. Do not use host networking in the default catalog.

For wireless labs, `mac80211_hwsim` is a kernel module. Run the lab in a dedicated VM with the module loaded, or in an explicitly labeled host-integrated mode; it is not a rootless container primitive. BLE virtual controllers may use BlueZ `vhci`, but the kernel HCI path is still a host dependency and needs the same treatment.

For cloud labs, prefer local emulators (LocalStack, MinIO, kind/k3s) with fake credentials. A real cloud account is a recipe, not a default lab: it is not disposable, it can incur cost, and it needs explicit teardown and cost guards. Container-escape and kernel labs run inside a VM; the VM is the disposable boundary, not the host.

### 5.7 How to avoid hundreds of broken labs

The failure mode is predictable: ingest thousands of CVEs, generate compose files, publish them as "labs," and watch them rot. The antidote is a funnel with evidence.

**Publication gate:**

- Two consecutive green runs on a clean host (not the author's machine).
- Build succeeds from a clean cache.
- Vulnerable probe passes; patched probe fails; negative control fails.
- Reset removes the marker.
- No host mount, socket, privileged flag, host network, public target, or unpinned image.
- License and provenance complete.
- Human pedagogy review: objectives, prerequisites, walkthrough, patch, detection.
- Signed manifest with `tested_at`, `expires_at`, and image digests.

**Lifecycle:**

- Nightly: build and test every published lab; record pass/fail, duration, image size, flake rate.
- Quarantine: two consecutive failures remove the lab from the default catalog and open an issue. It stays visible as "temporarily unavailable" with the reason.
- Refresh: base images and dependencies are updated deliberately, never automatically. A refresh re-runs the full gate.
- Deprecate: 90 days past `expires_at` → warning; 180 days → remove from default, keep in "archive"; a lab with no maintainer is archived, not silently broken.
- Metrics: build success ≥95%, flake rate <2%, start <60 s, reset <10 s, 100% of published labs tested nightly.

**Content guards:**

- No lab without a patched twin.
- No lab without a detection artifact.
- No lab without a license and a source.
- No "CVE of the week" unless it passes prevalence and pedagogy.
- No vendor media in a redistributed image.
- No exploit code with an unclear license; reimplement from the advisory or link only.
- No destructive lab in the default catalog; destructive variants are separate, labeled, and VM-bound.

**Illustrative funnel:**

| Stage | Count | What survives |
|---|---|---|
| Raw CVE candidates (KEV + NVD recent + Vulhub + Nuclei) | ~2,000 | Anything with a CVE, a product, and a version |
| Normalized and deduplicated concepts | ~300 | One record per concept cluster |
| Reproducible and license-clean | ~80 | Pinned build, no vendor media, safe |
| Pedagogically strong | ~40 | Clear delta, patch, detection, transfer |
| Launch | 28 | Two green runs, reviewed, signed |
| Backlog | 120 concepts | Not yet built; tracked with scores |

These numbers are illustrative, not measured. The shape is the point: a large intake, a small published catalog.

### 5.8 Pipeline stages and SLOs

| Stage | Owner | Output | SLO |
|---|---|---|---|
| Discover | automated | New CVE/KEV/Vulhub/Nuclei records | Daily |
| Normalize | automated | `candidate.json` with CVE/CWE/versions/patch | Same day |
| Gate | automated | Pass/fail on license, safety, reproducibility | Same day |
| Dedupe | automated + human | Concept cluster and disposition | Weekly |
| Prototype | author | Buildable vulnerable fixture | 1–2 days |
| Verify | author + CI | Patched fixture, probe, reset, detection | 1–2 days |
| Review | reviewer | Pedagogy/safety/license sign-off | 1 day |
| Publish | CI | Signed manifest, catalog entry | 1 day |
| Monitor | CI | Nightly result, quarantine, expiry | Continuous |
| Deprecate | maintainer | Archive or refresh | 90/180 days |

---

## 6. Launch catalog size and backlog

### 6.1 Labs, targets, recipes

| Type | Guided | Vulnerable/patched twins | Automated tests | Reset | Maintenance | Example |
|---|---|---|---|---|---|---|
| **Lab** | Yes: objectives, hints, walkthrough, patch, detection | Yes | Yes | Yes | Crucible-owned | Reflected XSS |
| **Target** | No: just a vulnerable app or VM | No | Health check only | Image/VM reset | Upstream or pinned | Juice Shop |
| **Recipe** | Manual steps and references | No | No | User-owned | Author/maintainer | WPS Pixie Dust on your own router |

This distinction is the antidote to catalog inflation. A target is useful; it is not a lab. A recipe is useful; it is not tested. Do not label either as a lab.

### 6.2 Recommended launch size

- **28 labs**, as listed in §4.6.
- **10 targets**: Juice Shop, DVWA, WebGoat, a curated Vulhub set, Metasploitable 2, Kubernetes Goat, CloudGoat (user-supplied AWS), LLMGoat or AIGoat, WiFiChallengeLab or WifiForge, and a BLE simulator.
- **14 recipes**: WPS Pixie Dust, WPA3 Dragonblood, KRACK, evil twin/802.1X, BLE GATT, BLE KNOB/BLESA, SweynTooth, WhisperPair, firmware/UART, kernel race, real cloud account, real CI/CD repo, Metasploit, DoS/availability.

If the team is one author, a **minimum viable launch of 12 labs** is better than 28 shallow ones: reflected XSS, stored XSS, CSRF, SQL injection, SSRF, IDOR, stack overflow, padding oracle, JWT, DNS rebinding, Kubernetes RBAC, and direct prompt injection. Add the rest after the harness and the review process are stable.

### 6.3 Recommended backlog size

- **120 concept entries** across the eight tracks (about 15 per track).
- **36 further verified lab candidates** (buildable, license-clean, pedagogically promising).
- **24 target candidates** (pinned images or VMs).
- **20 recipe candidates** (hardware, cloud, destructive).

Why 120 and not 500: a concept backlog is useful only if each entry has a score, a reason, and a possible fixture. A 500-item list becomes a wish list that nobody grooms. 120 is large enough to cover the tracks and small enough to review monthly.

### 6.4 Resourcing

- A solid lab takes **3–5 engineer-days**: 1 day target/fixtures, 1 day probe/tests, 1 day walkthrough/patch/detection, 0.5–1 day review and fixes.
- 28 labs ≈ **84–140 engineer-days**, or 4–7 months for one full-time author, 2–3 months for two.
- Add **20% maintenance** for nightly failures, base image refresh, and license reviews.
- The bottleneck is verification, not authoring. Budget accordingly.

### 6.5 Launch gate

Do not launch with 28 "planned" labs. Launch when:

- 28 labs pass the gate twice on clean hosts.
- 10 targets start and reset reliably.
- 14 recipes have been reviewed for safety and licensing.
- The catalog shows `tested_at`, `expires_at`, and target type.
- The default catalog contains no destructive or host-integrated lab.
- The CVE ingest pipeline produces scored candidates but does not auto-publish.

---

## 7. Licensing table

This table is a practical guide, not legal advice. Verify each artifact and each image; a repository license does not automatically cover third-party binaries inside an image.

| Source / artifact | What it covers | License | Commercial use | Modify | Redistribute | GPL-3.0 compatible | Crucible action |
|---|---|---|---|---|---|---|---|
| **SEED Labs** | Lab manuals, code, diagrams, VM images | CC BY-NC-SA 4.0 | No | Yes, same license | Yes, same license | **No** | Link/cite; recreate concepts; no copying |
| **SEED book / lectures** | Book and video courses | Copyright, all rights reserved | No | No | No | No | Reference only |
| **SEED Emulator** | Emulator software | GPL-3.0 | Yes | Yes | Yes, with source | **Yes** | May vendor with attribution |
| **SEED instructor manuals** | Solutions, watermarked PDFs | Private / all rights reserved | No | No | No | No | Do not use |
| **OWASP Juice Shop** | Vulnerable web app | MIT | Yes | Yes | Yes | Yes | Target; vendor/fork |
| **DVWA** | Vulnerable PHP app | GPL-3.0 | Yes | Yes | Yes | Yes | Target; vendor/fork |
| **OWASP WebGoat** | Guided Java app | GPL-2.0-or-later | Yes | Yes | Yes | Yes | Target; vendor/fork |
| **Vulhub** | Compose environments | MIT (compose) | Yes | Yes | Yes | Yes | Target; vendor compose; vendor images only if their licenses allow |
| **Metasploitable 2** | Vulnerable VM | BSD/GPLv2 per SourceForge; ambiguous | Check | Check | Check | Unclear | User-supplied; do not redistribute |
| **Metasploitable 3** | Vulnerable VMs | BSD-3 (Rapid7) | Yes | Yes | Yes | Yes | User-supplied Windows ISO; do not redistribute |
| **Metasploit Framework** | Exploitation tool | BSD-3 | Yes | Yes | Yes | Yes | External tool; as-is |
| **Nuclei templates** | Detection templates | MIT | Yes | Yes | Yes | Yes | Ingest with attribution |
| **ExploitDB** | PoCs and metadata | GPL-2.0 | Yes | Yes | Yes | Yes | Link-only unless provenance is clear; reimplement |
| **NVD / CVE** | Vulnerability data | US government work; public domain in the US | Yes | Yes | Yes | N/A | Ingest with attribution |
| **CISA KEV** | Exploited-vulnerability data | US government work; check KEV license | Yes | Yes | Yes | N/A | Ingest |
| **CWE** | Weakness taxonomy | MITRE terms; free with attribution | Yes | Yes | Yes, with notice | N/A | Ingest with attribution |
| **OWASP Top 10:2025** | Taxonomy | CC BY-SA 4.0 | Yes | Yes, same license | Yes, same license | **No** for copied text | Map IDs; write original descriptions |
| **OWASP LLM Top 10 2026** | Taxonomy | CC BY-SA 4.0 | Yes | Yes, same license | Yes, same license | **No** for copied text | Map IDs; write original descriptions |
| **OWASP Agentic Top 10 2026** | Taxonomy | CC BY-SA 4.0 | Yes | Yes, same license | Yes, same license | **No** for copied text | Map IDs; write original descriptions |
| **MITRE ATLAS** | AI adversary technique taxonomy | Apache-2.0 | Yes | Yes | Yes | Yes | Ingest technique IDs with attribution |
| **OWASP Cheat Sheets** | Guidance | CC BY-SA 4.0 | Yes | Yes, same license | Yes, same license | **No** for copied text | Reference; no copying |
| **PortSwigger Web Security Academy** | Articles, labs | Proprietary; personal use only | No | No | No | No | Link to home page; no copying |
| **HackTheBox / TryHackMe** | Hosted content | Proprietary | No | No | No | No | Reference only |
| **how2heap** | Heap techniques | MIT | Yes | Yes | Yes | Yes | Use with attribution |
| **pwn.college** | Course materials | BSD-2-Clause | Yes | Yes | Yes | Yes | Use with attribution |
| **CloudGoat** | AWS lab tool | BSD-3 | Yes | Yes | Yes | Yes | Recipe/target; real AWS guardrails |
| **Kubernetes Goat** | K8s lab | MIT | Yes | Yes | Yes | Yes | Target; vendor |
| **TerraGoat** | IaC lab | Apache-2.0 | Yes | Yes | Yes | Yes | Target; vendor |
| **WiFiChallengeLab** | WiFi lab | GPL-3.0 | Yes | Yes | Yes | Yes | Target/recipe; check VM image contents |
| **WifiForge** | WiFi tool | Apache-2.0 | Yes | Yes | Yes | Yes | Tool/target |
| **AIGoat** | AI labs | Apache-2.0 code; CC BY-NC-SA 4.0 content | Code yes; content no | Code yes; content same | Code yes; content same | Code yes; content no | Use code only; do not copy content |
| **LLMGoat** | AI lab | GPL-3.0 | Yes | Yes | Yes | Yes | Target; vendor |
| **DVAA** | AI agent lab | Apache-2.0 | Yes | Yes | Yes | Yes | Target; vendor |
| **OWASP Agentic AI Goat** | AI lab | GPL-3.0 | Yes | Yes | Yes | Yes | Target; vendor |
| **Ollama** | Local model runtime | MIT | Yes | Yes | Yes | Yes | Runtime; models are separate |
| **Model weights** | Models | Various (Llama, Gemma, etc.) | Check each | Check each | Check each | Check each | User downloads; pin license and digest |

Key conclusions:

- **SEED — and any other CC BY-NC-SA material, such as AIGoat's training content or the OWASP Docker Top 10 — cannot be mixed with GPL-3.0.** Treat it as a reference, not a dependency.
- **CC BY-SA 4.0 taxonomies are fine to map to, but not to copy into GPL-3.0 code or docs.** Use the IDs and write original text.
- **Vulhub's MIT license covers the compose files, not the vendor software inside the images.** Do not redistribute WebLogic, ColdFusion, Confluence, Jira, or other vendor media.
- **Metasploitable 2's license is ambiguous and the VM aggregates many third-party components.** Treat it as user-supplied.
- **AIGoat is split-licensed.** Code is Apache-2.0; training content is CC BY-NC-SA 4.0. Do not assume the code license covers the labs.

---

## 8. Concrete next steps

### Week 1: policy and schema

1. Add a **content license policy** to `plan/`:
   - Allowed for vendoring: MIT, BSD-2/3, Apache-2.0, GPL-2.0-or-later, GPL-3.0.
   - Reference-only: CC BY-NC-SA 4.0 (SEED), CC BY-SA 4.0 taxonomies, proprietary platforms.
   - Never: vendor media, unclear PoCs, instructor manuals, real credentials.
2. Write `plan/lab-catalog.md` with the 8 tracks, 5 tiers, `concept_id` scheme, and the 28 launch labs.
3. Define `lab.yaml` and `expected.json` schemas, including `tested_at`, `expires_at`, `provenance`, and `destructive`.
4. Build the **fixture harness**: build vulnerable, build patched, run probe, assert outcomes, reset, verify marker removal.
5. Add a license/provenance lint to `scripts/test.sh`: every lab has a license, a source, and a pinned digest.

### Weeks 2–3: three pilot labs

6. **Reflected XSS**: simplest browser probe; proves the browser-bot path.
7. **SQL injection**: proves a database target, a deterministic probe, and a prepared-statement patch.
8. **Stack overflow**: proves a compiled target, gdb/ASan, and a crash-safe probe.
9. Run each pilot twice on a clean host; record build time, start time, reset time, and flake rate.
10. Write the first `walkthrough.md`, `patch.md`, and `detect.md`; review them against the pedagogy gate.

### Weeks 4–6: breadth

11. Add CSRF, SSRF, IDOR, Python deserialization.
12. Add format string, heap UAF, TOCTOU, SUID privesc.
13. Add padding oracle, length extension, JWT, TLS/PKI.
14. Add sniffing/spoofing, ARP, DNS rebinding, firewall.
15. Add WPA2, BLE GATT, Kubernetes RBAC, CI/CD poisoning, direct/indirect prompt injection, excessive agency.
16. Start the CVE ingest MVP: NVD + KEV + EPSS + Vulhub + Nuclei → `candidates.json`; score and dedupe; do not auto-generate labs.

### Weeks 7–10: harden

17. Nightly CI across clean Ubuntu/Fedora/Arch hosts; quarantine on two failures.
18. Add the network namespace guard, resource limits, reset verification, and public-target rejection tests.
19. Add the LLM deterministic model double and the race-trial harness.
20. License audit every image and every PoC; replace unclear ones with original code or link-only.
21. Add 10 targets and 14 recipes; label them separately from labs.

### Weeks 11–12: launch

22. Reach 28 labs, each with two green runs, a patched twin, a detection artifact, and a signed manifest.
23. Publish the catalog with `tested_at`, `expires_at`, target type, and destructive badge.
24. Add the 120-concept backlog and a monthly grooming ritual.
25. Write the "SEED-inspired" attribution note and the reference links; do not copy content.

### Ongoing

- Monthly: review new KEV/EPSS/CVE candidates; promote or reject using the gates.
- Quarterly: refresh base images, re-test every lab, re-estimate prevalence, archive stale labs.
- Every release: verify the default catalog has no destructive, host-integrated, or unlicensed lab.

---

## Appendix A: SEED lab list (paraphrased)

**Software security:** Environment Variable and Set-UID; Buffer Overflow (Set-UID); Buffer Overflow (Server); Buffer Overflow (ARM64); Return-to-Libc (32-bit); Shellcode; Format String; Race Condition; Dirty COW; Shellshock.

**Web security:** XSS (Elgg); CSRF (Elgg); SQL Injection; Clickjacking (Cupcakes); Shellshock.

**Network security:** Packet Sniffing and Spoofing; ARP Cache Poisoning; ICMP Redirect; TCP Attacks; Mitnick Attack; Local DNS; Remote DNS (Kaminsky); DNS Rebinding; DNS Infrastructure; DNSSEC; DNS-in-a-Box; Firewall Exploration; Firewall Evasion; VPN Tunneling; VPN (mini project); BGP Exploration and Attack; Morris Worm; Heartbleed.

**Cryptography:** Secret-Key Encryption; Padding Oracle; Hash Length Extension; MD5 Collision; RSA; PKI; PRNG; TLS.

**Blockchain:** Blockchain Exploration; Smart Contract; Reentrancy Attack.

**Hardware/System:** Meltdown; Spectre.

**Mobile:** Android Repackaging; Android Rooting; Android Clickjacking (repo-only; the public site lists two).

Counts depend on whether multi-part DNS/BGP/VPN modules and the cross-listed Shellshock lab are counted separately. The public site's "40+" is the safe headline.

## Appendix B: Key sources

- SEED home: https://seedsecuritylabs.org/
- SEED labs: https://seedsecuritylabs.org/labs.html
- SEED lab setup: https://seedsecuritylabs.org/labsetup.html
- SEED 2.0 labs: https://seedsecuritylabs.org/Labs_20.04/
- SEED GitHub: https://github.com/seed-labs/seed-labs
- SEED license: https://github.com/seed-labs/seed-labs/blob/master/LICENSE.md
- SEED ARM testing: https://github.com/seed-labs/seed-labs/blob/master/lab-setup/apple-arm/Lab_Testing.md
- SEED Emulator: https://github.com/seed-labs/seed-emulator
- SEED instructor manuals: https://seedsecuritylabs.org/instructor_manual.html
- OWASP Top 10:2025: https://owasp.org/Top10/2025/
- CWE Top 25 2025: https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html
- CISA KEV: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- NVD API: https://nvd.nist.gov/developers/vulnerabilities
- FIRST EPSS: https://api.first.org/data/v1/epss
- OWASP Juice Shop: https://github.com/juice-shop/juice-shop
- Juice Shop challenges: https://juice-shop.github.io/tab_challenges.html
- DVWA: https://github.com/digininja/DVWA
- WebGoat: https://github.com/WebGoat/WebGoat
- WebGoat releases: https://github.com/WebGoat/WebGoat/releases
- Vulhub: https://github.com/vulhub/vulhub
- Metasploitable 2: https://docs.rapid7.com/metasploit/metasploitable-2
- Metasploitable 3: https://github.com/rapid7/metasploitable3
- Metasploit Framework: https://github.com/rapid7/metasploit-framework
- Nuclei templates: https://github.com/projectdiscovery/nuclei-templates
- ExploitDB: https://gitlab.com/exploit-database/exploitdb
- PortSwigger Web Security Academy: https://portswigger.net/web-security
- PortSwigger all labs: https://portswigger.net/web-security/all-labs
- PortSwigger terms: https://portswigger.net/web-security/certification/terms-and-conditions/website-terms-of-use
- OWASP LLM Top 10 2026: https://genai.owasp.org/top-10-for-llm-applications-2026/
- OWASP Agentic Top 10 2026: https://genai.owasp.org/top-10-for-agentic-applications-2026/
- MITRE ATLAS: https://atlas.mitre.org/
- OWASP Kubernetes Top 10 2025: https://kubernetes-top10.owasp.org/
- OWASP CI/CD Top 10: https://owasp.org/www-project-top-10-ci-cd-security-risks
- OWASP Docker Top 10: https://owasp.org/projects/docker-top-10
- CloudGoat: https://github.com/RhinoSecurityLabs/cloudgoat
- Kubernetes Goat: https://github.com/madhuakula/kubernetes-goat
- TerraGoat: https://github.com/bridgecrewio/terragoat
- WiFiChallengeLab: https://github.com/r4ulcl/WiFiChallengeLab-docker
- WifiForge: https://github.com/blackhillsinfosec/WifiForge
- mac80211_hwsim: https://docs.kernel.org/networking/mac80211_hwsim/mac80211_hwsim.html
- WhisperPair: http://whisperpair.eu/
- SweynTooth: https://asset-group.github.io/disclosures/sweyntooth/
- KNOB lab: https://s3.eurecom.fr/~rcayre/knob_lab
- AIGoat: https://github.com/AISecurityConsortium/AIGoat
- LLMGoat: https://github.com/SECFORCE/LLMGoat
- DVAA: https://github.com/opena2a-org/damn-vulnerable-ai-agent
- OWASP Agentic AI Goat: https://github.com/OWASP/OWASP-Agentic-AI-Goat
- how2heap: https://github.com/shellphish/how2heap
- pwn.college: https://github.com/pwncollege/pwncollege
