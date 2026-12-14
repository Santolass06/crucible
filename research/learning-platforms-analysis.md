# Learning Platforms as Product and Pedagogy References for Crucible

Research date: 14 December 2026. Public pages only. No account was created, no logged-in content was accessed, nothing was scraped in bulk, and no service, lab, or exploit was run. Product features change; the claims below are tied to the linked pages as read on that date. Where a feature is only visible after login (for example, some instructor dashboards), the report relies on the platform's public help centre or product page and does not claim to have tested the logged-in flow. This report is a product and pedagogy analysis, not legal advice.

## Contents

- [Executive summary](#executive-summary)
- [1. The four market models](#1-the-four-market-models)
- [2. Platform notes](#2-platform-notes)
- [3. Comparison](#3-comparison)
- [4. Ten ideas for Crucible](#4-ten-ideas-for-crucible)
- [5. Five ideas to avoid or defer](#5-five-ideas-to-avoid-or-defer)
- [6. The learning loop](#6-the-learning-loop)
- [7. Teacher and mentor workflow](#7-teacher-and-mentor-workflow)
- [8. Search, recommendation, and catalog metadata](#8-search-recommendation-and-catalog-metadata)
- [9. Licensing and ethics rules](#9-licensing-and-ethics-rules)
- [10. Next steps and measurements](#10-next-steps-and-measurements)
- [Sources](#sources)

## Executive summary

- **The market has four product models. Crucible is not a fifth platform; it is a local workbench that can host all four patterns.** Guided curricula (TryHackMe, HTB Academy, WebGoat), challenge arcades (HTB machines, pwn.college, OverTheWire, Juice Shop), investigation ranges (CyberDefenders, Blue Team Labs Online, LetsDefend), and enterprise capability platforms (Immersive Labs, RangeForce, SANS). Crucible is a local, native, evidence-first workbench. It should borrow the *learning design* of all four, not imitate their hosting or business model.
- **The highest-value imports are not gamification.** They are: a concept layer above labs, task-level checkpoints with a hint ladder, end-of-module assessments with withheld answers and a rubric, investigation labs that grade evidence and reasoning, a structured review bundle, a prerequisite/skill graph, transfer variants, code review, a local class pack, and transparent independence signals.
- **Crucible's biggest gap is the middle layer between a lab and a track.** `plan/lab-catalog.md` already has a strong concept-first catalog, tiers, tracks and 28 launch labs. It does not yet define what a learner must *show* inside a lab, what a concept page is, how a module is assessed, or how a teacher grades a bundle. The lab schema is strong on runtime and weak on pedagogy.
- **Blue-team platforms prove that evidence and reasoning can be assessed, not just flags.** CyberDefenders grades approach, Blue Team Labs Online asks investigation questions, LetsDefend tracks every candidate action and produces a report, and BTL1 uses a 24-hour practical exam with feedback. Crucible's existing review bundle is the right substrate; it needs a rubric, an investigation lab type, and per-question analytics.
- **Avoid or defer leaderboards, public writeups, hosted ranges, certification, and an answer-giving AI tutor.** They add operations, cheating, licensing, support and noise disproportionate to a local product. The platforms that do them well have teams, hosted identity, anti-cheat infrastructure and a certification business behind them.
- **Concrete next step:** extend `lab.yaml` with `concepts`, `skills`, `checkpoints`, `rubric`, `variants` and `evidence_types`; write one concept page; build one investigation lab; ship review-bundle schema v1; add a class-pack manifest. That is a four-week learning-layer slice, independent of the lab runtime milestones.

## 1. The four market models

| Model | Examples | Unit of learning | What it is good at | What it is bad at | What Crucible should take |
|---|---|---|---|---|---|
| **Guided curriculum** | TryHackMe paths, HTB Academy, WebGoat | Module → section → exercise → assessment | Structure, prerequisites, explanation, completion | Passive theory, answer-seeking, hosted dependency | Module/section/checkpoint hierarchy; end-of-module skills assessment; report as a graded artifact |
| **Challenge arcade** | HTB machines, pwn.college, OverTheWire, Juice Shop, CryptoHack | One challenge or machine | Motivation, transfer, discovery, low ceremony | Weak patch/detect, spoilers, completion is not competence | Single-observable objectives; flag/proof checks; ordered ladders; transfer variants |
| **Investigation range** | CyberDefenders, Blue Team Labs Online, LetsDefend, SANS DFIR | Alert/evidence set → questions → report | Evidence handling, triage, reasoning, communication | Hosted, heavy, subscription, manual grading | Alert queue, evidence viewer, timeline, analyst report, approach rubric |
| **Enterprise capability platform** | Immersive Labs, RangeForce, SANS, HTB Business | Cohort → exercise → measurement | Cohort reporting, framework mapping, benchmarking | Cost, operations, SaaS, vendor lock-in | Framework/competency mapping; cohort dashboard; measurable evidence (local version) |
| **Open targets** | VulnHub, Juice Shop, WebGoat, Metasploitable | A vulnerable app or VM | Realism, low cost, replayability | No pedagogy, no patched twin, no assessment | Use as targets, never label them labs |

The fifth row is not a product model; it is the content layer the other four draw on. A vulnerable app or VM becomes a lab only when it is wrapped in objectives, checkpoints, a patched control and an assessment.

Two market trends matter for reference stability: LetsDefend has announced it is joining Hack The Box ([LetsDefend](https://letsdefend.io/)), and Security Blue Team now trades as Centri, with Blue Team Labs Online as its lab platform ([Centri](https://securityblue.team/)). RangeForce has joined Cyberbit ([RangeForce](https://www.rangeforce.com/)). The platforms are consolidating; their public ideas remain useful even as the brands change.

## 2. Platform notes

### 2.1 TryHackMe

TryHackMe is the best-known beginner funnel: browser-based, gamified, 9+ million users, 1,400+ labs, and 380+ education institutions ([about](https://tryhackme.com/about), [classrooms](https://tryhackme.com/classrooms)). The learning unit is a **room**, broken into **tasks**; each task has a description and one or more questions. Rooms come in walkthrough, challenge and network varieties ([rooms](https://help.tryhackme.com/en/articles/6611837-rooms)). Difficulty is a three-colour scale (green/yellow/red) and is filterable ([difficulty](https://help.tryhackme.com/en/articles/6611846-room-difficulty-levels)).

The question UX is the important part. Many questions have a lightbulb hint, the answer box can show the expected shape with underscores, flags use a `THM{...}` format, and answers are case-sensitive ([stuck](https://help.tryhackme.com/en/articles/17696277-stuck-on-a-question), [incorrect](https://help.tryhackme.com/en/articles/17696028-my-answer-is-marked-as-incorrect)). This is a *checkpoint* model: a room is not "done" because the learner read it; it is done when the learner produces specific evidence at each step. The weakness is that the answer format can leak length and structure, and the public documentation describes a single hint button per question, not a multi-level ladder.

The engagement layer is elaborate: daily streaks are maintained by answering questions, with guidance to answer at least three per day, plus streak freezes and milestone badges ([streaks](https://help.tryhackme.com/en/articles/6596150-how-do-streaks-work)); weekly leagues place learners in small tiers of 10–30 from Bronze to Diamond, with promotion/demotion and first-blood bonuses ([leagues](https://help.tryhackme.com/en/articles/10517530-how-leagues-work)); weekly missions bundle a few tasks and reward an XP boost or streak freeze ([missions](https://help.tryhackme.com/en/articles/12630064-weekly-missions-your-7-day-game-plan-for-steady-progress)). This is a retention system, not a learning system. It works, but it optimises for return visits and speed, not for evidence quality.

The classroom layer is the most directly reusable. Teachers can map a syllabus, assign rooms and paths from Moodle or Canvas, auto-grade labs into the LMS gradebook, and use built-in anti-cheating ([classrooms](https://tryhackme.com/classrooms)). Reporting has tabs for engagement, content completion, skill growth, exercises/simulations and people; assignments have a question-and-answer report with attempts, first-time correctness, common wrong answers, per-learner history and CSV export ([reporting](https://help.tryhackme.com/en/articles/18347760-reporting)). The anti-cheat compares commands, HTTP requests and network traffic to a baseline of legitimate completions, and withholds points only for the specific question; it does not ban, penalise completion, or affect badges and streaks ([anti-cheat](https://help.tryhackme.com/en/articles/15538210-anti-cheating-explained-securing-our-competitive-ranks)). That is a mature, low-punitiveness model.

Paths are long and explicit. Pre Security is 7 modules, 31 labs and about 19 hours; SOC Level 1 is 14 modules, 65 labs and about 65 hours; Jr Penetration Tester is 18 modules, 98 labs and about 95 hours ([Pre Security](https://tryhackme.com/path/outline/presecurity), [SOC Level 1](https://tryhackme.com/path/outline/soclevel1), [Jr Penetration Tester](https://tryhackme.com/path/outline/jrpenetrationtester)). Each path declares prerequisites and a target role.

**Borrow:** task-level checkpoints; hint ladder; per-question analytics; assignment reports; evidence-based integrity that withholds credit rather than punishing; path-level time estimates and prerequisites.

**Do not borrow:** streaks and leagues as core mechanics; underscore answer formats that leak length; LMS coupling; the hosted answer economy.

### 2.2 Hack The Box and HTB Academy

HTB separates **practice** from **guided learning**. The Labs platform advertises 1,720 virtual labs, 742 hackable machines and 978 challenges ([Hacking Labs](https://www.hackthebox.com/hacker/hacking-labs)). Pro Labs are realistic enterprise Active Directory environments; completing one yields a certificate of completion and 40 CPE credits ([Pro Labs](https://www.hackthebox.com/hacker/pro-labs)). Seasons are 13-week competitions with one machine per week, a seven-day scoring window, points by difficulty and first blood, and five tiers based on flags submitted ([Seasons](https://help.hackthebox.com/en/articles/7041927-introduction-to-htb-seasons), [season page](https://www.hackthebox.com/hacker/seasons)).

HTB Academy is the strongest guided structure among the platforms reviewed. Modules mix theory, example commands and output, live target hosts, hands-on exercises as checkpoints, and a skills assessment at the end; paths group modules into job-role or skill sequences; tiers 0–IV control access; a student transcript records completion; and modules award CPE credits ([Academy FAQ](https://academy.hackthebox.com/faq)). The Academy for Business page adds admin dashboards, custom paths, progress reporting, and mapping to MITRE ATT&CK and NIST/NICE ([Academy for Business](https://academy.hackthebox.com/academy-for-business)).

The certification design is unusually rigorous. The CPTS requires 100% completion of the 28-module Penetration Tester path before the exam; the exam is a ten-day black-box engagement against a real AD network, with flags *and* a commercial-grade report; an instructor grades the report, gives feedback, and the candidate gets a second attempt; the certification does not expire ([CPTS](https://academy.hackthebox.com/preview/certifications/htb-certified-penetration-testing-specialist)). This is continuous evaluation plus a capstone, not a multiple-choice exam.

**Borrow:** module → section → exercise → skills assessment; answers withheld from assessments; the report as a required, graded artifact; instructor feedback and retake; competency mapping; custom paths; transcript.

**Do not borrow:** the cube economy; seasonal leaderboards; ten-day exam operations; hosted Pwnbox dependency.

### 2.3 PortSwigger Web Security Academy

PortSwigger is the best current **topic taxonomy** for web security. It is free, article-led, and lab-backed: each topic has a deep explanation and a set of isolated labs. XSS alone has 30 labs; SQL injection has 16 ([Academy](https://portswigger.net/web-security)). Labs are labelled Apprentice, Practitioner or Expert, and the learner progresses from Apprentice to Expert on the dashboard ([Getting started](https://portswigger.net/web-security/getting-started/index.html)). Learning paths provide a curated order ([Learning paths](https://portswigger.net/web-security/learning-paths)).

Each lab is a single observable objective, such as "perform a cross-site scripting attack that calls the `alert` function", followed by a **Solution** section and **Community solutions** ([example lab](https://portswigger.net/web-security/cross-site-scripting/reflected/lab-html-context-nothing-encoded)). The **mystery lab** hides the title and description so the learner must do recon and identify the vulnerability class without context; five Practitioner-level mystery labs are part of BSCP preparation ([mystery labs](https://portswigger.net/web-security/mystery-lab-challenge)). The Hall of Fame is a leaderboard for first solves ([Hall of Fame](https://portswigger.net/web-security/hall-of-fame)). The BSCP certification is a five-year, uniquely identified credential ([certification](https://portswigger.net/web-security/certification/index.html)).

**Borrow:** concept article as a first-class object; one observable per lab; difficulty labels; learning paths; mystery/transfer mode; solution reveal after an attempt; community solutions as an optional layer, not a default.

**Do not borrow:** the text, labs, solutions, screenshots or question banks; the personal-use-only content; the certification business.

### 2.4 pwn.college

pwn.college is the best example of an **ordered practice curriculum**. Material is split into **dojos**, each covering a high-level topic, and the material is designed to be tackled in order ([dojos](https://pwn.college/dojos)). The core path is Welcome → Linux Luminarium → Computing 101 → Playing With Programs → Intro to Cybersecurity → Program Security → System Security → Software Exploitation, with belts (white, orange, yellow, green, blue) earned sequentially ([belts](https://pwn.college/belts)). Dojos contain modules and challenges; Linux Luminarium alone has 128 challenges and reports 58,000+ unique hackers ([Linux Luminarium](https://pwn.college/dojo/linux-luminarium)).

The pedagogy is lecture + challenge. Modules link to slides and recorded lectures; challenges are autograded by flag submission and often require a single command or a small program; the platform records solves and shows 7-day, 30-day and all-time scoreboards for hackers and crews ([module example](https://pwn.college/linux-luminarium/hello/)). Educators can create private dojos, import pwn.college challenges or add their own, and run a course on the same infrastructure ([dojos](https://pwn.college/dojos)). The infrastructure is BSD-2-Clause ([dojo license](https://raw.githubusercontent.com/pwncollege/dojo/master/LICENSE)), but some modules are closed-source because they contain solutions, and the lectures/slides are reusable only for non-commercial purposes with attribution ([pwn.college](https://pwn.college/)).

The platform explicitly asks learners **not to post writeups, walkthrough videos or livestreams** of challenge solutions, because the challenges are used to grade university courses ([rules on the home page](https://pwn.college/)). That is a deliberate anti-spoiler norm, not an oversight.

**Borrow:** ordered dojo/module ladder; one challenge per concept; instant flag check; solve counts; educator-private cohorts with imported or original challenges; course packaging; the no-spoiler norm for assessment variants.

**Do not borrow:** belt/leaderboard gamification as the core; challenge content (some closed, lectures non-commercial); the assumption that a flag is the only proof.

### 2.5 Wargames and challenge libraries

**OverTheWire** is the archetypal SSH wargame. It offers a set of games with a suggested order: Bandit for Linux basics; then Natas (web), Krypton (crypto) or Leviathan (reverse engineering); then Narnia, Behemoth, Utumno and Maze for binary exploitation. Each game has its own SSH port and level progression ([wargames](https://overthewire.org/wargames/)). The rules forbid spoilers and publishing credentials, and the site states that all content is copyrighted and may not be redistributed without permission ([rules](https://overthewire.org/rules/)). The model is cheap, durable and excellent for foundations, but it captures no evidence beyond the next credential, has no patched control and no detection artifact.

**UnderTheWire** applies the same model to PowerShell, with games such as Century and sequential levels ([UnderTheWire](https://underthewire.tech/), [wargames](https://underthewire.tech/wargames)). It fills a real Windows/PowerShell gap that Crucible currently does not cover. The public site is a single-page app, so verify availability before relying on it; treat it as a reference for a shell-specific track, not as a content source.

**PicoCTF / CyLab Security Academy** is the classroom-friendly CTF model. The platform now lives at CyLab Security Academy after the picoCTF migration; it reports 1M+ learners, 16K+ classrooms and 12M+ challenge solves ([CyLab](https://cylabacademy.org)). It has 500+ challenges across eight domains (general skills, AI, crypto, web, forensics, binary exploitation, reverse engineering, blockchain), learning paths, timed events with scoreboards, and classrooms where teachers assign paths and challenges, see class averages and progress by category and difficulty, export assignment and classroom results as CSV, and run a short class scrimmage with a live scoreboard ([CyLab](https://cylabacademy.org), [educators](https://cylabacademy.org/educators.html)). Hints open one at a time and stay open when the learner returns ([updates](https://cylabacademy.org/updates/2026-12-01-step-by-step-hints.html)). This is the closest thing to a lightweight, low-cost classroom CTF layer.

**Nightmare** is a linear binary-exploitation and reverse-engineering course built around 90+ CTF challenges. It is deliberately structured with multiple problems per topic, documented writeups, and only open-source tools ([Nightmare](https://guyinatuxedo.github.io/)). No explicit license file was found in the public repository at the time of writing, so treat it as link-only. The multiple-problems-per-topic pattern is the durable idea: one problem to learn the technique, several more to prove transfer.

**ROP Emporium** is a small, high-quality ladder of eight ROP challenges, each teaching one primitive (ret2win, split, callme, write4, badchars, fluff, pivot, ret2csu), available for x86, x86-64, ARMv5 and MIPS. The beginner's guide explicitly says there are clues but no spoilers, and discourages ROP-chain generators so the learner builds chains manually ([ROP Emporium](https://ropemporium.com/), [guide](https://ropemporium.com/guide.html)). No explicit license was found; link only.

**CryptoHack** is the best example of a subject-specific progression. It has courses (Introduction, Modular Arithmetic, Symmetric Cryptography, Public-Key Cryptography, Elliptic Curves), categories (RSA, Diffie-Hellman, ECC, hashes, lattices, isogenies, ZKPs), points and levels, and trophies at 25/50/75/100% category completion. After solving a challenge, a Solutions link lets learners post private GitHub Gists and read/upvote others' solutions; the platform provides a Docker image and an API for user stats ([CryptoHack](https://cryptohack.org/), [FAQ](https://cryptohack.org/faq/)). Content is free but no explicit reuse license is stated; link only.

**Borrow from this group:** ordered ladders, single-primitive challenges, multiple problems per topic, instant proof, post-solve solution sharing, shell-specific tracks, classroom export, and the no-spoiler norm.

**Do not borrow:** persistent SSH services as the product; credentials as the only proof; challenge text/binaries; no-license content.

### 2.6 Blue-team and investigation platforms

**LetsDefend** is a simulated SOC: learners investigate real attacks inside a browser-based SOC, with courses, learning paths, MITRE ATT&CK-mapped content, and challenges ([LetsDefend](https://letsdefend.io/)). Its hiring assessment is particularly relevant: an employer sends an incident to a candidate, the candidate investigates, and the employer gets a detailed report plus a record of every activity the candidate performed ([skill assessment](https://letsdefend.io/soc-analyst-skill-assessment)). That is an evidence-and-process assessment, not a quiz.

**Blue Team Labs Online (BTLO)** is a gamified investigation platform covering incident response, digital forensics, security operations, reverse engineering and threat hunting. Investigations are scenario-driven: the learner follows a narrative and uncovers the actor's actions, then answers questions. Points are awarded by difficulty; there are global and country leaderboards, ranks, badges and titles; PRO subscribers get 281 unique investigation labs and an in-browser client ([BTLO](https://blueteamlabs.online/)). The scenario narrative plus question sequence is the reusable structure.

**Security Blue Team / Centri** runs BTL1, a junior blue-team certification with eight domains spanning security fundamentals, phishing analysis, threat intelligence, digital forensics, SIEM, incident response and exam preparation, 330+ lessons, 23 browser labs, about 30–40 hours of content, and a 24-hour practical incident-response exam with immediate grading and detailed feedback, plus one free resit ([BTL1](https://securityblue.team/certifications/blue-team-level-1)). It maps to NICE's Cyber Defense Analyst role and awards a Credly badge. The exam's feedback loop is the important part: the learner gets a diagnosis, not just a score.

**CyberDefenders** is a SOC-analyst platform with a cyber range, blue-team labs, and certifications (CCDL1/CCDL2). CCDL1 assesses six domains: phishing analysis, network and endpoint security, SIEM and log analysis, digital forensics, cloud threat detection, and incident handling. It explicitly says candidates must "think like an analyst" and show investigative reasoning, not just correct answers ([CCDL1](https://cyberdefenders.org/certifications/certified-cyberdefender-level1/)). The older CCD exam is described in candidate reviews on the site as a 48-hour, five-section practical with manually evaluated approach and a report ([CyberDefenders](https://cyberdefenders.org/)). The platform also runs CyberRange scenarios built from real incidents.

**Borrow:** alert/evidence/question/report structure; timeline and IOC reconstruction; process/approach grading; tracked candidate activity; framework mapping; feedback and retake.

**Do not borrow:** hosted SOC simulators; subscription lab libraries; leaderboards/ranks; manual grading at scale.

### 2.7 Enterprise, range, and classroom platforms

**Immersive Labs** is an enterprise capability platform. It sells hands-on labs, role-based paths, cyber drills, tabletop/crisis exercises, benchmarking and reporting, with content mapped to MITRE ATT&CK, NIST and other frameworks. Its "Resilience Score" combines nine measured factors into a single benchmarked value; the platform also has an AI lab builder and agent-validation labs ([Immersive](https://www.immersivelabs.com/), [labs](https://www.immersivelabs.com/solutions/labs)). The reusable idea is the **measurement layer**: capability is reported by role, framework, cohort and time, not by course completion.

**RangeForce** (now part of Cyberbit) is a cloud range for defensive teams. Its model is a quarterly cycle: Prime (context labs) → Drill (team exercise in a live range with real tools) → Map (gap analysis against risks, frameworks and roles) → Upskill (labs and solo range). It reports SOC metrics such as response times and TTP coverage, and offers team leaderboards ([RangeForce](https://www.rangeforce.com/), [platform](https://www.rangeforce.com/platform)). The **skills cycle** is a better fit for Crucible than a one-off lab: individual labs prepare a team exercise, and the exercise reveals gaps for the next cycle.

**SANS** is the instructor-led and range model. SANS Cyber Ranges include NetWars (Core, Cyber Defense, DFIR, GRID, Healthcare, ICS), custom ranges, and self-paced Skills Quest/DFIR Continuous. Skills Quest offers guided challenges with hints, a personalized scorecard, CPE credits, and leaderboards only for cohorts; it advertises 60+ hours of content over 6 or 12 months ([SANS Cyber Ranges](https://www.sans.org/cyber-ranges/), [Skills Quest](https://www.sans.org/cyber-ranges/skills-quest/)). NetWars adds a tournament format and a Tournament of Champions. The reusable idea is the **scorecard**: a per-learner proficiency summary that an instructor can act on.

**PentesterLab** is the code-review and real-CVE specialist. It advertises 800+ hands-on labs, 700+ videos, in-depth code review across languages and frameworks, badges and certificates of completion, and support that gets learners unstuck "without spoiling the answer" ([PentesterLab](https://pentesterlab.com/)). Its exercises require manual exploitation and often writing your own tooling; most labs include a video explaining the bug, the exploit and the remediation. This is the closest philosophical match to Crucible's code-first, exploit-source approach.

**Borrow:** cohort/framework reporting; skills cycles; scorecards; code review; "write your own tool"; support without spoilers; badges as private progress, not public status.

**Do not borrow:** enterprise SaaS, real commercial tool licences (Splunk, CrowdStrike, etc.), AI agent validation, certification operations.

### 2.8 Targets and open vulnerable apps

**VulnHub** is a library of user-submitted vulnerable VMs. Each entry has a difficulty label, a scenario description, flags (often user/root), and a download; there is no guided path, no patched twin, and no assessment ([VulnHub](https://www.vulnhub.com/)). It is useful as a *target* source and as a reminder that user-supplied targets are a legitimate category. Individual VM licences vary; do not redistribute.

**OWASP Juice Shop** is the best-documented open vulnerable web app. The code is MIT-licensed ([OWASP project page](https://owasp.org/www-project-juice-shop/)); the companion guide is CC BY-NC-ND 4.0 ([guide](https://pwning.owasp-juice.shop/companion-guide/latest)). It has a score board with difficulty stars, multi-level hints, tags, filters, free-text search, success notifications, progress autosave/backup, and "Find It / Fix It" coding challenges where the learner identifies the vulnerable line and chooses the fix ([challenge tracking](https://pwning.owasp-juice.shop/companion-guide/latest/part1/challenges.html)). It also has a documented `cheatScore` based on time, difficulty, hints and tutorials, with an explicit warning that the score is unreliable and must not be used to sanction learners ([cheat detection](https://pwning.owasp-juice.shop/companion-guide/latest/part5/cheat-detection.html)). The trainer's guide recommends one instance per participant, a tutorial mode that unlocks challenges by difficulty tier, and MultiJuicer for per-student hosting ([trainer's guide](https://pwning.owasp-juice.shop/companion-guide/latest/part4/trainers.html)).

**OWASP WebGoat** is a deliberately insecure Java/Spring application with lesson-based exercises, hints and solutions, and a companion attack server (WebWolf). It is GPL-2.0-or-later and runs locally via Docker or a standalone JAR ([WebGoat](https://owasp.org/www-project-webgoat/), [source](https://github.com/WebGoat/WebGoat)). It is the clearest example of the "lesson → exercise → hint → solution" pattern in a self-contained app.

**Borrow:** difficulty stars, tags, search, multi-level hints, Find It/Fix It, tutorial mode, one instance per learner, local-only warnings, per-student reset.

**Do not borrow:** the Juice Shop guide text (CC BY-NC-ND), confetti/score-board gamification as a core, the assumption that a target is a lab.

### 2.9 What the market does not do well

| Gap | Who does it best | Who does it poorly | Crucible opportunity |
|---|---|---|---|
| Concept layer above labs | PortSwigger, HTB Academy, WebGoat | CTF arcades, VulnHub | A concept page per `concept_id`, linked from every lab and indexed by search |
| Prerequisite graph | HTB paths, pwn.college order, THM paths | Most labs are one-shot; paths are linear lists | A real DAG with "ready now", "next", and cycle detection |
| Evidence and report grading | CyberDefenders, BTL1, HTB CPTS | CTF platforms grade flags only | Review bundle + rubric + per-question analytics |
| Offline, private, local-first | pwn.college infra, Juice Shop local, WebGoat local | THM, HTB, PortSwigger, Immersive, RangeForce are hosted | Crucible's native local lab is the differentiator |
| Spaced repetition | Almost nobody | Everyone | A review queue that reschedules missed concepts and hint-heavy runs |
| Transfer variants | PortSwigger mystery labs, Nightmare multiple problems, ROP Emporium ladder | Most labs are one target, one solution | Guided → transfer → retest variants of the same concept |
| Classroom without a cloud LMS | pwn.college private dojos, Juice Shop MultiJuicer, CyLab classrooms | Most platforms need hosted accounts | A local class pack + signed review bundle |
| Integrity without surveillance | THM withholds points; Juice Shop warns its cheat score is unreliable | Hidden proctoring, opaque bans | Transparent, local independence signals and a retest recommendation |

## 3. Comparison

### 3.1 Pedagogical model

| Platform | Guided vs free play | Theory/practice | Prerequisites | Difficulty | Hints | Solution reveal | Retry | Assessment |
|---|---|---|---|---|---|---|---|---|
| **TryHackMe** | Guided walkthrough rooms → challenge rooms | Medium theory, high practice | Path prerequisites, not enforced | 3 colours | Lightbulb hint per question, often one level | Hints, not full answers | Unlimited | Questions/flags, room completion, paths |
| **HTB Academy** | Guided modules + skills assessments | High theory + labs | Paths and tiers; CPTS requires 100% path | Fundamental → Insane; tiers 0–IV | Community/Discord, not answer keys | Not in skills assessments | Unlimited practice; 2 exam attempts | Skills assessments, exam + report |
| **HTB Labs** | Free play | Low theory | None enforced | Easy → Insane | Guided Mode/walkthroughs on VIP | Walkthroughs | Unlimited | Flags, Pro Labs certificate |
| **PortSwigger** | Guided article → isolated lab → mystery lab | High theory + focused practice | Topic order, not enforced | Apprentice/Practitioner/Expert | Lab objective; solution | Solution + community solutions | Unlimited | Lab solved state, BSCP exam |
| **pwn.college** | Ordered practice | Lectures/slides + challenges | Dojo order, enforced by belts | Belt order | Challenge text; no official solution | No writeups policy | Unlimited | Flags, solve counts, belts |
| **OverTheWire** | Free play, suggested order | Minimal theory | Suggested order, not enforced | Levels | Community chat, no spoilers | No official solutions | Unlimited | Next-level credentials |
| **CyLab/PicoCTF** | Guided paths + CTF events | Low/medium theory | Path order, not enforced | Topic/difficulty | One-at-a-time hints | Hints, not full solutions | Unlimited | Flags, scoreboard, classroom progress |
| **Nightmare/ROP Emporium** | Linear challenge course | Minimal theory, deep practice | Linear order | Progressive | Clues, no spoilers | No official spoilers | Unlimited | Challenge completion |
| **CryptoHack** | Courses + categories | Short lessons + puzzles | Course order, not enforced | Points/levels | Challenge text | Post-solve solution gists | Unlimited | Flags, trophies, scoreboard |
| **LetsDefend/BTLO** | Guided investigation scenarios | Medium theory + practice | Paths, not enforced | Beginner → hard | Scenario questions; limited hints | Some writeups/answers | Unlimited | Questions, points, reports |
| **CyberDefenders/BTL1** | Guided course + practical exam | High theory + investigation | Recommended experience | Entry → advanced | Course hints; exam no answers | Feedback after grading | Retake policy varies | Questions + approach + report |
| **Immersive/RangeForce** | Role paths + team drills | High context, real tools | Role/competency | Role-based | Scenario hints | After-action review | Repeat cycles | Dashboards, metrics, scorecards |
| **SANS** | Instructor-led + ranges | High theory + practice | Course prerequisites | All levels | Hints in Skills Quest | Instructor/scorecard | Replay | NetWars scorecard, GIAC |
| **PentesterLab** | Guided labs + code review | Medium theory, deep practice | None enforced | Badges/certificates | Support without spoilers | Videos/walkthroughs | Unlimited | Badges, certificates |
| **Juice Shop** | Tutorial mode → free play | Minimal theory | Tutorial tiers | 1–6 stars | Multi-level hints | Hints + mitigation links | Unlimited | Score board, Find It/Fix It |
| **WebGoat** | Guided lessons | Medium theory | Lesson order | Lesson-based | Hints | Solutions | Unlimited | Lesson completion |

The pattern: **guidance is strongest where the platform owns the curriculum** (HTB Academy, THM paths, PortSwigger topics, WebGoat), and **assessment is strongest where the platform owns the exam** (HTB CPTS, BTL1, CyberDefenders). CTF platforms are strong at motivation and transfer but weak at explanation, patching and evidence. Almost nobody does spaced repetition, and almost nobody enforces prerequisites as a graph rather than a list.

### 3.2 UX and product features

| Platform | Paths | Progress | Gamification | Search/filters | Recommendations | Reset/snapshots | Multi-target |
|---|---|---|---|---|---|---|---|
| **TryHackMe** | Yes, with time estimates | Room/path progress | Points, badges, streaks, leagues, missions | Difficulty, topic, search | Paths, curriculum mapper | Room restart | Network rooms |
| **HTB Academy** | Job-role, skill, custom | Module/path %, transcript | Cubes, tiers, CPE | Catalogue, paths | Paths, custom paths | Lab reset | Some modules |
| **HTB Labs** | Tracks | Machine/challenge progress | Rank, seasons, bloods | Difficulty, category | Guided mode, tracks | Instance reset | Pro Labs/AD |
| **PortSwigger** | Learning paths | Apprentice→Expert | Hall of Fame | Topics, labs | Paths | Lab reset | No |
| **pwn.college** | Dojos/belts | Solve counts, belts | Belts, scoreboards | Search, dojo list | Ordered dojos | Persistent workspace | Some dojos |
| **OverTheWire** | Suggested order | Level | None | Game list | Suggested order | Persistent | No |
| **CyLab** | Learning paths | Challenge/path progress | Scoreboards, events | Topic, difficulty | Paths | Challenge reset | Events |
| **CryptoHack** | Courses/categories | Points, levels, trophies | Trophies, scoreboard | Categories | Courses | Challenge reset | No |
| **LetsDefend/BTLO** | Learning paths | Course/lab progress | Points, ranks, badges | Category, difficulty | Paths | Lab reset | SOC scenarios |
| **CyberDefenders** | Certifications/range | Lab/cert progress | Points, badges | Category | Roadmap | Lab reset | CyberRange |
| **Immersive/RangeForce** | Role paths, skills plans | Dashboards, readiness | Leaderboards (cohort) | Role, framework | Skills plans, gap analysis | Range reset | Team ranges |
| **SANS** | Courses, ranges | Scorecard | Leaderboards (cohort) | Focus area, role | Learning paths | Range reset | NetWars |
| **PentesterLab** | Badges/certificates | Badge progress | Badges | Exercises, categories | Tracks | Lab reset | No |
| **Juice Shop** | Tutorial mode | Score board %, backup | Stars, confetti | Tags, difficulty, status, free text | Tutorial tiers | Restart/self-heal | MultiJuicer |
| **WebGoat** | Lessons | Lesson completion | None | Menu | Lesson order | Restart | WebWolf |

Bookmarks and notes are inconsistent across the public documentation; most platforms expect learners to keep external notes or rely on a room-level notes field, and none of the reviewed platforms treats notes as first-class evidence. Crucible's project/notes model can be a differentiator if notes are attached to a checkpoint and carried into the review bundle.

The best UX ideas for Crucible are not the loud ones. They are **filters that match the learner's available time and prerequisites**, **progress that reflects evidence rather than clicks**, **search that understands concepts and tools**, and **reset/replay that preserves the old run**. The gamification layer is optional and, for a local tool, mostly noise.

### 3.3 Teaching and classroom

| Platform | Assignments/LMS | Cohort progress | Grading | Feedback | Anti-cheat | Certificates | Privacy model |
|---|---|---|---|---|---|---|---|
| **TryHackMe** | Moodle/Canvas, auto-grade | Reporting tabs, per-person | Auto-graded questions | Assignment Q&A reports | Activity baseline; points withheld | THM certs | Hosted; GDPR mode |
| **HTB Academy** | Business seats, custom paths | Admin dashboard | Skills assessments, exams | Instructor report feedback | Exam rules | HTB certs | Hosted |
| **pwn.college** | Private dojos, course dojos | Course/dojo | Flag autograding | Discord/mentor | No-writeup norm | Belts, no certs | Hosted |
| **CyLab** | Classrooms, assign paths/challenges | Class progress, CSV export | Auto-graded flags | Teacher comments | CTF norms | No certification program | Hosted |
| **Immersive** | Cohorts, role paths | Framework/cohort dashboards | Scenario validation | After-action review | Enterprise controls | Badges | SaaS |
| **RangeForce** | Skills plans, team drills | Gap analysis, metrics | Exercise performance | After-action review | Enterprise controls | No certs | SaaS |
| **SANS** | Instructor-led, NetWars | Scorecards | Scorecard, GIAC | Instructor feedback | Tournament rules | GIAC | Hosted/in-person |
| **Juice Shop** | MultiJuicer, CTF server | Central CTF server | Auto-graded challenges | None built-in | Cheat score (unreliable) | No certs | Self-hosted |
| **PortSwigger** | None | Individual dashboard | Lab solved | Community | None | BSCP | Hosted |
| **Blue team** | Hiring assessments, certs | Candidate/cohort reports | Manual/auto | Detailed reports | Tracked activity | BTL1/CCD | Hosted |

The classroom market is split between **LMS-integrated auto-grading** (THM), **instructor-graded capstones** (HTB), **private course dojos** (pwn.college), and **lightweight class CTFs** (CyLab, Juice Shop). Crucible cannot compete with an LMS on integration, but it can compete on **local ownership, evidence quality, and a bundle a teacher can grade offline**. That is a real gap.

On plagiarism specifically, the public documentation is thin. THM and Juice Shop publish telemetry/time-based integrity signals; HTB and the blue-team certifications rely on instructor or manual review of reports; pwn.college and OverTheWire rely on no-spoiler community norms. None of the reviewed platforms advertises a text-plagiarism detector for learner reports. Crucible should not pretend to have one; it can compare bundles for identical evidence hashes or command sequences and flag them for human review.

### 3.4 Evidence and reporting

| Platform | What is captured | How proof is represented | What is missing |
|---|---|---|---|
| **TryHackMe** | Answers, completion, points, activity telemetry | Correct answer/flag | No report, no patch/detect, no evidence artifact |
| **HTB Academy** | Flags, skills assessments, exam report | Flags + commercial report | Report is exam-only; no per-lab evidence |
| **PortSwigger** | Lab solved state, progress | Lab completion | No report, no patch/detect |
| **pwn.college** | Flags, solve counts | Flag | No report, no patch/detect |
| **OverTheWire** | Level credentials | Next password | No evidence beyond credential |
| **CyLab** | Flags, challenge/path progress | Flag | No report |
| **CryptoHack** | Flags, points, trophies | Flag | No report |
| **Juice Shop** | Challenge solved, cheat score, webhook metrics | Challenge completion | No report, no patch/detect |
| **CyberDefenders** | Answers + approach + report | Answers, report, manual grade | Hosted, manual |
| **BTL1** | 24h exam answers + feedback | Answers, report/notes, feedback | Exam-only |
| **LetsDefend** | Candidate activity + report | Detailed report | Hosted |
| **Immersive/RangeForce** | Scenario performance, metrics | Dashboards, scores | Vendor-defined, hosted |
| **Crucible (today)** | Transcript, commands, screenshots, exploit source, patch/detect notes | Review bundle | No rubric, no per-question analytics, no investigation type, no hashes/timeline yet |

Crucible already captures more raw evidence than most platforms. The missing layer is **structure**: objectives, checkpoints, rubric, timeline, evidence hashes, redaction, and a comparison between the vulnerable and patched runs. That is exactly what a teacher needs.

### 3.5 Licensing and ethics

| Source | License/status | What Crucible may do |
|---|---|---|
| **TryHackMe** | Proprietary | Link, study product/pedagogy, no copying |
| **Hack The Box / HTB Academy** | Proprietary | Link, reference, no copying |
| **PortSwigger Web Security Academy** | Proprietary, personal use | Link, use topic taxonomy as a coverage checklist, no copying |
| **pwn.college** | Infrastructure BSD-2-Clause; lectures/slides non-commercial with attribution; some modules closed | Reuse infrastructure code with attribution; link content; no challenge copying |
| **OverTheWire** | All rights reserved; no redistribution | Link only; no credentials or writeups |
| **UnderTheWire** | No explicit reuse license found | Link only |
| **PicoCTF / CyLab** | Copyright CMU; public pages | Link, reference; no challenge copying |
| **Nightmare** | No explicit license found | Link only |
| **ROP Emporium** | No explicit license found | Link only; do not redistribute binaries |
| **CryptoHack** | No explicit reuse license; solutions are user-submitted | Link only |
| **LetsDefend** | Proprietary | Link, reference |
| **Blue Team Labs Online / Centri** | Proprietary | Link, reference |
| **CyberDefenders** | Proprietary | Link, reference |
| **Immersive / RangeForce / SANS** | Proprietary | Link, reference |
| **PentesterLab** | Proprietary | Link, reference |
| **VulnHub** | Site copyrighted; individual VM licences vary | Link only; user downloads |
| **OWASP Juice Shop** | Code MIT; companion guide CC BY-NC-ND 4.0 | Use as a target; do not copy the guide |
| **OWASP WebGoat** | GPL-2.0-or-later | May vendor as a target with source/notice obligations; check lesson content |
| **SEED Labs** | CC BY-NC-SA 4.0 | Link/recreate concepts; already analyzed in `research/upstream/seed-labs-analysis.md` |

The licensing rule is simple: **ideas, methods and product patterns are not copyrightable; expression is.** A lab name, a hint sentence, a solution paragraph, a diagram, a screenshot, a flag, a challenge binary or a VM image is expression. Reimplement the technique with original text, code and targets, and record provenance.

## 4. Ten ideas for Crucible

Each idea names the source pattern, the change to Crucible, why it fits the existing plan, and the proof that would make it real. The table at the end maps them to surfaces and milestones.

### 4.1 Concept pages as first-class content

**Borrowed from:** PortSwigger topic pages, CryptoHack courses, HTB Academy module sections, SEED's concept-first taxonomy.

**Change:** add `content/concept/<concept_id>.md`, one page per concept, with front matter for title, track, CWE/OWASP mapping, prerequisites, reading time, and references. The body is a short original article: mental model, where the pattern appears, how to test it, how to fix it, how to detect it, and two or three self-check questions. Every lab links to its concept page; search indexes the concept body; the lab card shows "Learn the concept" before "Start the lab".

Crucible's current `walkthrough.md` explains one lab. A concept page explains the *class* of bug and survives CVE churn. It is also the cheapest way to make the 120-concept backlog useful before the labs exist.

**Fits:** `plan/lab-catalog.md` concept-first design; global search; the 28-lab launch set; the 120-concept backlog.

**Proof:** a guard that every launch lab's `concept_id` resolves to a concept file; a link checker for references; a reading-time check; a search test that a concept query returns both the concept page and its labs.

### 4.2 Task-level checkpoints with a hint ladder

**Borrowed from:** TryHackMe tasks/questions/hints, Juice Shop multi-level hints, PortSwigger's single-observable lab objectives.

**Change:** add a `checkpoints` array to `lab.yaml`. Each checkpoint has an id, a prompt, an answer type, an optional proof capture, a hint ladder, and a solution-reveal policy. Answer types should cover the evidence Crucible actually produces: exact string, regex, flag, file hash, file content, DOM marker, HTTP status/body, command exit code, PCAP filter match, and multiple choice. A checkpoint can require a captured command or screenshot, not just a typed answer.

A lab is complete only when the required checkpoints pass and the patched/detection checkpoints pass. Hints unlock one at a time; the first is free, later hints are recorded, and the solution is revealed only after a failed-attempt threshold or an explicit confirmation. Record `attempts`, `hints_used`, `solution_revealed`, and `time_on_checkpoint`.

**Fits:** lab catalog, review bundle, lab progress UI, `plan/features.md` lab checklist.

**Proof:** fixture tests for each answer type (correct passes, wrong fails); a test that solution reveal is recorded; a test that a lab with a failed patch checkpoint cannot be marked complete; a test that hints are ordered and not all returned at once.

### 4.3 End-of-module assessment with withheld answers and a rubric

**Borrowed from:** HTB Academy skills assessments and CPTS report, BTL1 exam feedback, SANS scorecards.

**Change:** add `module.yaml` with `labs[]`, `assessment`, `rubric`, `pass_threshold`, `time_limit` (optional), `allowed_hints: none`, `allow_solution_reveal: false`, and `report_required: true`. The assessment uses a *different* target or variant from the practice labs; answers live only in the teacher key; the learner must produce a report and a patched/detection result. The rubric grades technical correctness, evidence quality, patch/detect quality, communication, and independence.

A module without an assessment is a path, not a course. The assessment is what turns a pile of labs into a claim of competence.

**Fits:** review bundle, lab authoring, `.crucible` packages, teacher workflow.

**Proof:** a test that the assessment target digest differs from every practice target; a test that student bundles contain no answer key; a test that a sample bundle grades deterministically against the rubric; a test that a missing report fails.

### 4.4 Investigation labs: alert → evidence → questions → report

**Borrowed from:** CyberDefenders, Blue Team Labs Online, LetsDefend, SANS DFIR ranges.

**Change:** add `kind: investigation` to the lab schema. An investigation lab ships a read-only evidence set (small synthetic logs, a PCAP, a disk/memory image, a phishing email, alert JSON, a file tree), a question sequence with points, an expected timeline/IOC list, and an analyst-report template. The UI needs an evidence viewer: log table with filters, PCAP summary, file tree/text/hex, timeline, and a notes pane. The learner answers questions and writes findings with severity, evidence references, and containment recommendations.

This is the missing blue-team surface in Crucible. The existing projects/evidence/search model is already the right substrate; the lab type gives it a guided exercise.

**Fits:** Detection & Response track in `plan/lab-catalog.md`; projects/evidence; review bundle; safe-by-default lab runtime (read-only, no network).

**Proof:** a fixture investigation with known answers; a test that all evidence files are read-only; a test that the report requires findings, evidence references and containment; a test that a wrong IOC fails; a redaction test with a planted secret.

### 4.5 A structured, redacted, signed review bundle

**Borrowed from:** TryHackMe assignment reporting, HTB CPTS report, CyberDefenders approach grading, Immersive/RangeForce dashboards.

**Change:** define `crucible.review.v1` as a JSON schema plus a read-only HTML view. It should contain: assignment metadata, student pseudonymous id, lab id/version/concept, run id, objectives and status, checkpoints with attempts/hints/solution flags, evidence with SHA-256 and captions, findings with severity and remediation, the vulnerable/patched outcome, detection artifact, self-assessment, instructor rubric/grade/feedback, and a timeline. The HTML view is a single self-contained file with no executable lab content.

Redaction is a first-class feature: credentials, tokens, cookies, personal data and host secrets are removed by default; the teacher can request a less-redacted view with an explicit, recorded choice. The bundle can be signed by the student and verified by the teacher, but signing is optional.

A minimal skeleton:

```json
{
  "schema": "crucible.review.v1",
  "assignment": {"id": "web-fundamentals", "title": "Web Fundamentals"},
  "student": {"id": "anon-7f3c"},
  "lab": {"id": "lab-web-xss-reflected", "version": "1.0.0", "concept_id": "web.xss.reflected"},
  "run": {"id": "run-2026-12-14-001", "started_at": "...", "ended_at": "...", "result": "complete"},
  "objectives": [{"id": "explain-context", "status": "met", "evidence": ["ev-1", "ev-2"]}],
  "checkpoints": [{"id": "recon.entrypoint", "attempts": 2, "hints_used": 1, "solution_revealed": false, "correct": true}],
  "evidence": [{"id": "ev-1", "type": "screenshot", "sha256": "...", "caption": "Unencoded payload in the HTML response"}],
  "findings": [{"title": "Reflected XSS in search", "severity": "medium", "evidence": ["ev-1"], "remediation": "Context-aware output encoding"}],
  "patch_detect": {"patched_probe": "blocked", "detection": "payload pattern in access log"},
  "self_assessment": "I can explain the context and the fix.",
  "instructor": {"grade": "10/12", "rubric": {}, "feedback": "Good evidence; tighten the detection rule."}
}
```

**Fits:** the existing teaching review bundle feature in `plan/features.md`; project export; report/export pipeline; privacy/local-first stance.

**Proof:** schema validation; a redaction test with a planted password/token; a test that the bundle contains no `.sh`, `.exe`, container or lab package; a test that the HTML opens offline and has no external requests; a test that the CSV export matches the bundle.

### 4.6 Competency map, prerequisite graph, and explainable recommendations

**Borrowed from:** HTB Academy MITRE/NIST mapping, TryHackMe path time estimates, pwn.college ordering, Crucible's `concept_id`.

**Change:** extend `lab.yaml` with `skills[]`, `concepts[]`, `prerequisites[]`, `time_minutes`, `tier`, `track`, `evidence_types[]`, `assessment_types[]`, and `runtime`. Build a DAG of concepts and labs, not a list of paths. The catalog gets facets for skill, concept, time, prerequisite status, tier, track, target type, destructive mode and evidence type. Recommendations are rule-based and explain themselves: "You completed HTTP foundations; this lab teaches reflected XSS; it takes 45 minutes; the prerequisite is met."

**Fits:** lab catalog, global search, recommended paths, dashboard.

**Proof:** a test that an unmet prerequisite blocks "ready now"; a test that a 30-minute filter excludes a 90-minute lab; a test that a prerequisite cycle is rejected; a test that every recommendation includes a reason; a test that a missing `concept_id` fails the catalog guard.

### 4.7 Mystery and transfer variants

**Borrowed from:** PortSwigger mystery labs, Nightmare's multiple problems per topic, ROP Emporium's single-primitive ladder.

**Change:** each concept lab can declare `variants`: `guided` (the current lab), `transfer` (same concept, different framework/target, title and concept hidden), and `retest` (new seed/target, hints off). After the guided lab, the UI offers "Prove it on an unfamiliar target". The transfer card shows only track, tier, time and target type; the concept is revealed after completion. The retest is what a teacher assigns after feedback.

**Fits:** lab catalog, replay, review bundle, module assessment.

**Proof:** a test that the transfer variant uses a different image digest or target; a test that hints are disabled; a test that the concept label is hidden in the UI until solved; a test that a transfer success is recorded separately from the guided success.

### 4.8 Code review: Find It / Fix It

**Borrowed from:** Juice Shop coding challenges, PentesterLab code review, Crucible's side-by-side code viewer.

**Change:** add `code_review` to `lab.yaml`: a code snippet, the vulnerable line(s), a set of candidate fixes, the correct fix, and an explanation. After the exploit checkpoint, the learner must identify the vulnerable line(s) and choose or write the fix; the app grades it and then shows the real patch diff. For CVE labs, use the actual vulnerable function and patch; for concept labs, use the fixture code.

This is a natural extension of Crucible's code viewer and its requirement that every lab ship a patch. It turns "the exploit worked" into "I can explain and repair the bug".

**Fits:** exploit walkthrough, patch.md, code viewer, review bundle.

**Proof:** a test that the wrong line fails; a test that the correct fix is not revealed before submission; a test that the patch diff in the lab matches the fixture; a test that the code snippet is loaded from the lab package, not the host.

### 4.9 Class pack, teacher key, and local cohort

**Borrowed from:** pwn.college private dojos, Juice Shop MultiJuicer/trainer guide, TryHackMe assignments, HTB custom paths.

**Change:** extend `.crucible` with a `classpack/` section: `classpack.json` (title, version, modules, labs, schedule, rubric, hint and solution policy, due dates, pass thresholds), `teacher/` (answer key, rubric, model report, expected evidence hashes), and a student manifest that excludes `teacher/`. The student pack also omits or locks the walkthrough, solution notes and exploit annotations until the checkpoint/solution policy releases them; the teacher pack keeps the full versions. The teacher builds or imports a pack, exports a student pack, distributes it as a file, and imports the returned review bundles into a local Class view. No accounts, no server, no student data leaving the teacher's machine.

The class pack is the offline answer to an LMS. It preserves Crucible's privacy stance and gives a teacher a repeatable way to run a cohort. A class pack cannot relax Safety Mode or the lab guard: a destructive lab in a pack still requires the global destructive opt-in and an explicit start.

**Fits:** lab packages, authoring, review bundle, teacher workflow.

**Proof:** a test that the student pack contains no `teacher/` directory; a test that the teacher key is integrity-checked and never present in the student pack; a test that importing a bundle cannot execute code; a test that the Class view works with pseudonymous IDs only.

### 4.10 Transparent independence signals, not leaderboards

**Borrowed from:** TryHackMe's activity-baseline anti-cheat (points withheld, completion preserved), Juice Shop's cheat score with its explicit "do not sanction" warning, OverTheWire's no-spoiler norm.

**Change:** record hints used, solution reveals, attempts, time on task, variant type (guided/transfer/retest), and whether the learner opened the walkthrough. Show a simple label: `independent`, `hint-assisted`, `solution-assisted`. The label is visible to the student and included in the review bundle; it triggers a *retest recommendation*, not a punishment. Do not monitor the clipboard, compute a hidden global cheat score, accuse, or send telemetry anywhere by default.

This is the ethical version of anti-cheat for a local product: transparency, agency, and a path to prove the skill again.

**Fits:** review bundle, lab replay, module assessment.

**Proof:** a test that a hint-assisted run is labelled but still passes; a test that a solution-revealed run triggers a retest recommendation; a test that no independence data leaves the device; a test that the label is explained in the UI.

### 4.11 How the ideas land on Metasploit, BLE/WiFi, and the CVE pack

These are not extra ideas; they are the concrete mapping to Crucible's other surfaces.

- **Metasploit:** keep the raw `msfconsole` as the product promises. Add a `msf-session` checkpoint that records the module path, `RHOSTS`/`RPORT`, payload, session id, and a fixed benign proof command; the lab terminal still allows arbitrary commands inside the disposable target. The review bundle carries the console transcript and the session transcript, not a recording of the user's whole desktop. Code review can point at the target's vulnerable function and the vendor patch. Do not wrap, filter, or auto-run modules; the checkpoint observes, it does not drive.
- **BLE/WiFi:** add evidence types `pcap`, `handshake`, `rssi-history`, `gatt-tree` and `monitor-log`. A checkpoint can require a capture file with a SHA-256 and one decoded field (BSSID, handshake, characteristic UUID, Fast Pair model id). The review bundle includes capture metadata and a redacted screenshot; it never includes account keys or HFP audio. Destructive deauth, WPS and WhisperPair variants stay behind the lab/destructive opt-in and an explicit target; the internal adapter is never put into monitor mode.
- **CVE pack:** link each CVE entry to its concept page and, when a lab exists, to that lab. The pack stays proof-only: no checkpoints, no exploit code, no full shell. The lab carries the full learning loop, the exploit source, the patch and the detection. This preserves the existing separation between the pack and the lab.
- **Projects/search:** lab sessions, review bundles and investigation evidence attach to the current project; the same search index covers concepts, labs, CVEs, tools, evidence and reports. A teacher can search a project for "all runs of `web.xss.stored` with hint-assisted results" without leaving the machine.

### Mapping to existing surfaces

| Idea | Existing surface | Suggested phase | Effort |
|---|---|---|---|
| 4.1 Concept pages | Lab catalog, search | M4B/M5B | S per page |
| 4.2 Checkpoints + hints | Lab catalog, review bundle | M4B | M |
| 4.3 Module assessment + rubric | Review bundle, authoring | M5B | M |
| 4.4 Investigation labs | Detection track, projects/evidence | M5B/M6 | L |
| 4.5 Review bundle v1 | Teaching review bundle | M4B | M |
| 4.6 Competency/prereq graph | Lab catalog, search | M4B | M |
| 4.7 Mystery/transfer variants | Lab catalog, replay | M5B | M |
| 4.8 Code review Find/Fix | Walkthrough, patch, code viewer | M5B | S/M |
| 4.9 Class pack + teacher key | Lab packages, authoring | M5B/M6 | M |
| 4.10 Independence signals | Review bundle | M4B | S |

## 5. Five ideas to avoid or defer

### 5.1 Global leaderboards, leagues, and streaks

**What it is:** weekly leagues with promotion/demotion, first-blood bonuses, daily streaks, streak freezes, global and country rankings.

**Why not now:** it optimises for speed and return visits, not evidence. TryHackMe's league machinery is seven tiers with groups of 10–30, promotion/demotion zones, first-blood bonuses and weekly resets ([leagues](https://help.tryhackme.com/en/articles/10517530-how-leagues-work)); HTB Seasons is 13 weeks, weekly machines, a seven-day window, points by difficulty and blood, five tiers, and prizes ([Seasons](https://help.hackthebox.com/en/articles/7041927-introduction-to-htb-seasons)). Both require hosted identity, anti-cheat, moderation and a content cadence that a local product cannot justify. Streaks create anxiety and reward answering three questions over understanding one.

**What to do instead:** a private progress dashboard, per-track completion, an optional personal review queue, and a teacher-run class CTF with a local scoreboard if a cohort wants competition. No global rank.

### 5.2 A public writeup or solution marketplace

**What it is:** user-posted writeups, walkthroughs, solution scripts and video links, visible to everyone.

**Why not now:** spoilers destroy the assessment value of a lab, plagiarism is hard to police, moderation is endless, and copying user writeups creates copyright and provenance problems. pwn.college explicitly asks learners not to post writeups or walkthrough videos because its challenges grade university courses ([pwn.college](https://pwn.college/)); OverTheWire forbids spoilers and publishing credentials ([rules](https://overthewire.org/rules/)). PortSwigger hosts community solutions; CryptoHack links to post-solve Gists. Both have accounts and a hosted context; Crucible does not.

**What to do instead:** solution reveal after an attempt, private learner notes, a teacher-released model answer after submission, and optional export of a learner's own bundle. Keep it local.

### 5.3 Hosted multi-tenant ranges or a SaaS classroom

**What it is:** a hosted lab/range service or classroom platform where students connect to shared infrastructure, with accounts, provisioning and an operator.

**Why not now:** hosting means provisioning, isolation, abuse handling, uptime, data protection, incident response and support. Immersive, RangeForce, CyberDefenders and HTB all run this as a business with a team; a local native app should not take on that surface. It also conflicts with Crucible's privacy and offline-first design.

**What to do instead:** local labs, local class packs, signed review bundles, and a teacher's own machine as the cohort hub. If remote access is ever needed, make it a single-user remote sensor, not a multi-tenant service.

### 5.4 A certification or proctored exam program

**What it is:** a branded credential with an exam, identity checks, proctoring, a pass mark, a certificate and renewal.

**Why not now:** certifications need psychometrics, exam security, proctoring, appeals, legal terms, customer support and brand trust. HTB CPTS is a ten-day exam with a commercial report and instructor grading ([CPTS](https://academy.hackthebox.com/preview/certifications/htb-certified-penetration-testing-specialist)); BTL1 is a 24-hour practical exam with feedback and a resit ([BTL1](https://securityblue.team/certifications/blue-team-level-1)); CyberDefenders runs a 48-hour practical with manual grading ([CyberDefenders](https://cyberdefenders.org/)). That is a company, not a feature.

**What to do instead:** a course-completion record and a reviewed portfolio (the review bundle). Let a teacher or employer assess the evidence; do not claim certification.

### 5.5 An AI tutor that gives answers or grades free text

**What it is:** a chat assistant that explains the lab, answers questions, reveals steps, or grades a learner's report.

**Why not now:** an answer-giving tutor destroys the checkpoint model; a free-text grader needs calibration, bias testing and appeal handling; a hosted model adds cost, privacy risk and a dependency. TryHackMe's Echo is a hosted feature inside a platform with a content team ([stuck](https://help.tryhackme.com/en/articles/17696277-stuck-on-a-question)); Crucible has no such team or moderation layer.

**What to do instead:** a retrieval-only hint assistant that answers *only* from the lab's approved hint/concept text, refuses to reveal the solution, cites the concept page, and logs that it was used. Or no AI at all until the concept/checkpoint content is structured. If a model is added later, make it local, deterministic where possible, and refusal-first.

## 6. The learning loop

The loop below is the concrete version of `plan/lab.md`'s learning flow. It adds artifacts and gates to each stage so the review bundle is a by-product of learning, not an afterthought. Time shares are for a 45–90 minute lab.

| Stage | Time share | Learner action | App artifact | Gate/proof |
|---|---|---|---|---|
| **0. Place** | 1 min | Choose a lab from a filtered, explained recommendation | Catalog card: concept, tier, time, prerequisites, target, destructive badge, evidence types | Runtime available; prerequisites met or explicitly waived; destructive lab requires lab mode |
| **1. Brief** | 3–5 min | Read scenario, scope, rules, success criteria, safety boundary | `brief_ack`, `scope`, `rules` | Learner acknowledges lab-only target; no public target |
| **2. Recon** | 10–20% | Enumerate the target; identify service, version, entry point | Commands, output, screenshots, fingerprint | Checkpoint `recon.service` and `recon.entrypoint` pass |
| **3. Concept** | 5–10 min | Read the concept page; answer 2–3 self-check questions | `concept_read`, `concept_check` | Concept check passes (or learner explicitly skips with a recorded reason) |
| **4. Exploit** | 30–40% | Form a hypothesis, attempt, observe, adjust | Exploit source, transcript, marker/flag/hash | Checkpoint `exploit.proof` passes; hints/solution use recorded |
| **5. Evidence** | 10% | Capture and annotate proof: what it proves, what it does not | `evidence[]` with SHA-256, caption, timestamp | At least one evidence item per objective; no unredacted secret |
| **6. Patch/detect** | 15–20% | Apply the patch or switch to the patched twin; re-run the probe; write a detection artifact | Patched probe result, patch diff, detection rule/log query | `patch.proof` = blocked; `detect.proof` fires on vulnerable, not patched |
| **7. Review** | 10 min | Self-assess against the rubric; compare with the model answer if released | Review bundle, self-assessment, instructor feedback slot | All required checkpoints pass; bundle validates; no executable content |
| **8. Replay/transfer** | Optional | Reset, run again with hints off, or solve a transfer variant | New run id, old bundle preserved, transfer result | Transfer success recorded separately; retest recommended if hint/solution-assisted |

Safety Mode is not the lab gate: the lab is a separate surface. The lab's own destructive badge and explicit start are the gate; Safety Mode only governs normal-app CVE content. A class pack cannot change that.

### A worked example: reflected XSS

1. **Place:** the card says `web.xss.reflected`, T1, 45 minutes, prerequisite `web.http.foundations`, target `container + browser`, evidence `dom-marker`, `screenshot`, `http-response`, destructive `none`. The recommendation explains: "You completed HTTP foundations; this is the next concept in Web & API; 45 minutes fits your filter."
2. **Brief:** the scenario is a search page that reflects the query. Success is a benign DOM marker in the victim browser, plus a patched rerun where the marker is absent. The learner acknowledges the target is local.
3. **Recon:** the learner captures the request/response, identifies the reflected parameter and the HTML context. Checkpoint: "Which parameter is reflected, and in what context?" Answer: `q`, HTML body.
4. **Concept:** the concept page explains reflected vs stored vs DOM, output encoding, and CSP. Self-check: "Why is HTML entity encoding not enough in a JavaScript string context?"
5. **Exploit:** the learner injects a benign marker (`<img src=x onerror=...>` or a DOM marker), captures the browser evidence, and records the payload. The hint ladder goes from "look at the search reflection" to "the context is HTML body" to "you need an event handler because script tags may be filtered".
6. **Evidence:** a screenshot, the HTTP response, and a one-line caption: "The response contains the unencoded payload; the browser executes it; this proves reflected XSS, not stored XSS."
7. **Patch/detect:** apply output encoding, re-run the probe, see the marker absent; write a detection rule for the payload pattern in the access log. The review bundle contains the vulnerable and patched responses side by side.
8. **Review:** the learner self-assesses "I can explain the context and the fix" and the teacher/mentor confirms or corrects.
9. **Replay/transfer:** reset; run a DOM XSS variant with the title hidden; or retest the same concept with a different parameter and framework.

The same loop works for a CVE lab (replace "concept" with the CVE mechanics and the patch diff), a memory lab (replace the DOM marker with a crash/control-flow proof), a wireless lab (replace the HTTP response with a handshake/PCAP), and an investigation lab (replace "exploit" with "reconstruct the intrusion").

### What makes this loop different

- **Evidence is required at every stage, not just at the end.** The learner cannot "finish" by typing a flag; the bundle must contain the proof.
- **The patched control is a gate, not a bonus.** This is already a Crucible rule; the loop makes it visible to the learner.
- **Detection is a first-class outcome.** Most platforms stop at exploitation; Crucible can show the log/PCAP/EDR artifact that would catch the attack.
- **Replay preserves the old run.** The learner can compare the first attempt with the retest; the teacher can see growth.
- **Transfer is separate from completion.** A guided success is not mastery; a transfer success is.

## 7. Teacher and mentor workflow

The workflow assumes no accounts, no server and no student data leaving the teacher's machine. It is the offline counterpart of TryHackMe's LMS assignments, HTB's business dashboard, pwn.college's private dojos and Juice Shop's MultiJuicer.

| Step | Actor | Action | Artifact |
|---|---|---|---|
| **1. Build or select** | Author/instructor | Choose a module, labs and an assessment; write the rubric and teacher key | `classpack/` source |
| **2. Publish student pack** | Instructor | Strip `teacher/` and lock/omit walkthroughs and solution notes, pin lab versions/digests, set hint policy, due date, pass threshold | `classpack.crucible` (student) |
| **3. Assign** | Instructor | Distribute the file; record a local pseudonymous ID mapping | Cohort roster (local) |
| **4. Run** | Student | Import the pack, run each lab, capture evidence, export the bundle | `review-bundle.html/json` |
| **5. Submit** | Student | Optional signature; no executable content; redaction by default | Signed bundle |
| **6. Review** | Instructor | Import bundles into a local Class view; inspect checkpoints, evidence, hints, timeline | Class dashboard |
| **7. Feedback** | Instructor | Comment per objective and overall; release the model answer after submission | `feedback.json` / annotated bundle |
| **8. Grade** | Instructor | Apply the rubric; confirm or override the suggested grade; export CSV | Gradebook (local) |
| **9. Retest** | Student/instructor | Run a transfer/retest variant with hints off; compare with the first bundle | New bundle + comparison |
| **10. Archive** | Instructor | Keep bundles, grades and feedback locally; optional encrypted backup | Course archive |

### Rubric example

Use a 0–3 scale per criterion; a module pass is, for example, 8/12 with no criterion below 1.

| Criterion | 0 | 1 | 2 | 3 |
|---|---|---|---|---|
| **Technical correctness** | No working exploit/proof | Partial or accidental | Works with guidance | Works independently and explains why |
| **Evidence quality** | No evidence | Screenshot only, unexplained | Relevant evidence with captions | Complete, hashed, reproducible, distinguishes proof from non-proof |
| **Patch/detect** | None | Patch or detection attempted | Both present but incomplete | Both verified, with before/after evidence |
| **Communication** | None | Sparse notes | Clear report with findings | Concise, prioritized, actionable, audience-aware |
| **Independence** | Solution copied | Hint-assisted | Mostly independent | Independent, including transfer variant |

### Privacy and integrity

- The teacher key never ships in the student pack. A guard test must prove it.
- Student IDs are pseudonymous; the mapping stays with the teacher. No names, emails or IPs in the bundle unless the teacher explicitly adds them.
- The review bundle is read-only HTML/JSON, no scripts that execute lab code, no container images, no `.crucible` package.
- Independence signals are visible to the student and explained. A hint-assisted run is not a failure; it triggers a retest recommendation.
- Do not use a hidden cheat score to accuse. Juice Shop's own documentation warns that its score is unreliable and should not be used to sanction ([cheat detection](https://pwning.owasp-juice.shop/companion-guide/latest/part5/cheat-detection.html)). Apply the same caution.
- If the cohort is remote, the teacher distributes files through the institution's existing secure channel; Crucible does not upload anything.

## 8. Search, recommendation, and catalog metadata

### 8.1 Metadata

Extend `lab.yaml` with the learning fields; keep the existing runtime fields unchanged.

```yaml
id: lab-web-xss-reflected
title: Reflected XSS
kind: concept            # concept | cve | investigation | recipe | target
concept_id: web.xss.reflected
concepts: [web.xss.reflected, web.output-encoding]
skills: [http, javascript, browser-devtools]
track: web
tier: T1
time_minutes: 45
prerequisites: [web.http.foundations]
variants: [guided, transfer, retest]
evidence_types: [dom-marker, screenshot, http-response]
checkpoints:
  - id: recon.entrypoint
    prompt: "Which parameter is reflected, and in what context?"
    answer: {type: exact, value: "q; HTML body"}
    hints:
      - "Look at the search request and response."
      - "The parameter is the one you typed into the search box."
      - "The context is between HTML tags."
    solution_after_attempts: 3
  - id: exploit.proof
    prompt: "Capture the browser marker and the unencoded response."
    answer: {type: dom-marker, value: "crucible-xss-marker"}
    proof: {type: screenshot, required: true}
  - id: patch.proof
    prompt: "Re-run the probe against the patched twin."
    answer: {type: http-body, value: "marker=absent"}
rubric: rubric-web-xss.md
destructive: none
runtime: {type: container, ram_mb: 512, ports: [8080]}
tested_at: 2026-12-14
expires_at: 2027-03-14
```

For an investigation lab, add:

```yaml
kind: investigation
evidence:
  - {type: pcap, path: evidence/traffic.pcap, sha256: "..."}
  - {type: log, path: evidence/access.log, sha256: "..."}
questions:
  - id: q1
    prompt: "What is the earliest confirmed foothold?"
    answer: {type: exact, value: "2026-... / 10.0.0.5 / POST /upload"}
report:
  required_sections: [summary, timeline, findings, iocs, containment]
```

### 8.2 Search

Use SQLite FTS5 for the planned full-text search, with one index over: lab title, objectives, concept page title/body, tags, CVE/CWE IDs, tool names, commands, detection artifacts, and evidence types. Add normalized facet tables, not a search service.

Queries should support natural phrasing:
- `xss 45 minutes` → concept/title match + time filter.
- `privesc after linux basics` → skill/concept match + prerequisite readiness.
- `detection lab with pcap` → `kind=investigation` + `evidence_types` contains `pcap`.
- `CVE-2024-23897` → CVE field + variant.
- `web api auth` → track/skill/concept synonyms.

Add synonyms for common abbreviations (LFI/file inclusion, RCE/command injection, privesc/privilege escalation, XSS/cross-site scripting). Keep the synonym file reviewable; no opaque embeddings.

### 8.3 Recommendation

Use a deterministic, explainable pipeline:

1. **Hard filters:** runtime available on this host; lab policy permits the lab (the lab is separate from Safety Mode, but destructive and host-integrated labs still require their explicit opt-in); time fits the requested window; track/tier; prerequisites met (or explicitly waived); destructive/host-integrated hidden by default.
2. **Score:** goal match (skill/concept/track), readiness (prereq completion or assessment pass), time fit, diversity (avoid repeating the same concept), freshness (`tested_at`/`expires_at`), evidence quality (does the lab have patch/detect and a review bundle?), and difficulty fit (one tier above the learner's median, not more).
3. **Explain:** produce a one-line reason with the matched fields. "You completed HTTP foundations; this lab teaches reflected XSS; 45 minutes; prerequisite met."
4. **Review queue:** concepts with a failed checkpoint, hint-assisted run, or solution reveal resurface after 7 and 30 days as a transfer/retest variant.

Do not rank by popularity, points, streaks or leaderboard position. A local product has no meaningful global popularity signal, and popularity is a poor proxy for what a learner needs next.

### 8.4 Teacher search and path building

The same index powers a teacher view:
- Filter by skill, concept, time, prerequisite, assessment type and evidence type.
- Add labs to a module; the builder computes total time and validates the prerequisite DAG (no cycles, no missing prerequisites, no orphan labs).
- Add an assessment and rubric; pin lab versions/digests; export a student pack and a teacher pack.
- See coverage: which skills/concepts the module covers, which prerequisites it assumes, which evidence types it produces.

This is the practical version of HTB's custom paths and pwn.college's private dojos, without a hosted LMS.

## 9. Licensing and ethics rules

These rules extend the existing SEED/upstream policy and should be enforced by a guard in `scripts/test.sh`.

1. **Ideas are reusable; expression is not.** Product patterns (paths, hints, checkpoints, rubrics, cohorts) are fair to study and reimplement. Lab text, hints, solutions, diagrams, screenshots, flags, challenge binaries, VM images and course videos are not.
2. **Link, don't lift.** For proprietary platforms (TryHackMe, HTB, PortSwigger, Immersive, RangeForce, SANS, LetsDefend, BTLO/Centri, CyberDefenders, PentesterLab), link to the public page and write original content.
3. **No-license means link-only.** Nightmare, ROP Emporium and CryptoHack have no explicit reuse license in their public materials; do not redistribute their challenges or binaries.
4. **OverTheWire is all rights reserved.** Do not copy challenge text, binaries, configurations or credentials; link only ([rules](https://overthewire.org/rules/)).
5. **pwn.college is split.** The dojo infrastructure is BSD-2-Clause and compatible with GPL-3.0 with attribution; the lectures/slides are non-commercial with attribution; some modules are closed-source. Reuse the infrastructure only, not the challenge content ([license](https://raw.githubusercontent.com/pwncollege/dojo/master/LICENSE), [pwn.college](https://pwn.college/)).
6. **Juice Shop is split.** The app code is MIT; the companion guide is CC BY-NC-ND 4.0. Use the app as a target; do not copy the guide ([OWASP](https://owasp.org/www-project-juice-shop/), [guide](https://pwning.owasp-juice.shop/companion-guide/latest)).
7. **WebGoat is GPL-2.0-or-later.** It can be vendored as a target with source and notice obligations; check the lesson content and third-party components ([WebGoat](https://github.com/WebGoat/WebGoat)).
8. **SEED is CC BY-NC-SA 4.0.** Link/cite and recreate concepts with original text, code and targets; do not copy manuals, code, diagrams or VM images. The SEED Emulator is GPL-3.0 and can be evaluated separately. See `research/upstream/seed-labs-analysis.md`.
9. **No real credentials or PII in labs or bundles.** Investigation evidence is synthetic or licensed; redaction is on by default; a planted-secret test proves it.
10. **Record provenance.** Every lab, concept page, image, exploit and detection artifact has a license, a source URL and a pinned digest in `sources.lock`. The license lint fails the build if any is missing.
11. **No trademark or endorsement.** Do not use platform names or logos in the product UI; a "References" card can say "Concept inspired by [platform]; independent text, code and target" with a link.
12. **Respect assessment norms.** Do not publish Crucible flags, solutions or walkthroughs for an active class pack. The teacher key is separate and signed.

## 10. Next steps and measurements

### Four-week learning-layer slice

**Week 1 — schema and concept page**
- Add `concepts`, `skills`, `prerequisites`, `time_minutes`, `evidence_types`, `checkpoints`, `rubric`, `variants` to the `lab.yaml` schema.
- Write the concept-page template and one pilot page (`web.xss.reflected`).
- Write `crucible.review.v1` JSON schema and the HTML view skeleton.
- Add guards: concept resolves, prerequisite DAG is acyclic, no answer key in student bundle.

**Week 2 — checkpoints and analytics**
- Implement the checkpoint engine for exact/regex/flag/hash/DOM-marker/HTTP-body types.
- Add the hint ladder and solution-reveal policy; record attempts/hints/solution flags.
- Add per-question analytics and CSV export.
- Pilot on reflected XSS and SQL injection.

**Week 3 — investigation lab pilot**
- Build one investigation lab with an access log, a small PCAP, 10 questions, a timeline and a report template.
- Add the minimal evidence viewer (log table, PCAP summary, file/text, notes).
- Add the analyst-report rubric and a redaction test.

**Week 4 — class pack and module assessment**
- Add `classpack/` to `.crucible`, with teacher-key stripping and signing.
- Build one module (Web fundamentals) with a final assessment and rubric.
- Run a two-person dry run: one learner, one reviewer; measure time-to-grade and bundle completeness.

### Measurements

Track what a learner or teacher feels, not vanity metrics:
- Lab start time, reset time, checkpoint pass rate, hint usage, solution-reveal rate.
- Evidence completeness (objectives with evidence / total objectives).
- Transfer/retest pass rate after a hint-assisted or solution-assisted first run.
- Teacher grading time per bundle, feedback turnaround, rubric agreement between two reviewers.
- Redaction failures (must be zero), bundle size, offline-open success.
- Learner-reported clarity ("I can explain the bug and the fix") before/after.

Do not optimise for points, streaks, leaderboard rank, time-to-solve alone, or number of labs shipped.

### Definition of done for the learning layer

A launch lab is "learning-complete" when:
- its `concept_id` resolves to a concept page;
- it has at least three checkpoints, including one recon, one exploit and one patch/detect;
- every checkpoint has a hint ladder and a recorded solution policy;
- it declares evidence types and produces a review bundle;
- it has a vulnerable and patched run with the patched probe failing;
- it has a detection artifact;
- it has at least one transfer or retest variant, or an explicit reason why not;
- it passes the license/provenance lint and the bundle has no executable content.

That definition is deliberately stricter than "the exploit works". It is the difference between a demo and a lab that teaches.

The first commit should be the schema and its guards, not another lab. A lab that cannot declare what it teaches and what proof it requires is not ready for the catalog.

## Sources

Public pages accessed 14 December 2026. Links are provided for reference; only short attributed phrases are quoted, and no lab content, solutions, or media are reproduced.

**TryHackMe**
- https://tryhackme.com/about
- https://tryhackme.com/classrooms
- https://help.tryhackme.com/en/articles/6611837-rooms
- https://help.tryhackme.com/en/articles/6611846-room-difficulty-levels
- https://help.tryhackme.com/en/articles/17696277-stuck-on-a-question
- https://help.tryhackme.com/en/articles/17696028-my-answer-is-marked-as-incorrect
- https://help.tryhackme.com/en/articles/6596150-how-do-streaks-work
- https://help.tryhackme.com/en/articles/10517530-how-leagues-work
- https://help.tryhackme.com/en/articles/12630064-weekly-missions-your-7-day-game-plan-for-steady-progress
- https://help.tryhackme.com/en/articles/15538210-anti-cheating-explained-securing-our-competitive-ranks
- https://help.tryhackme.com/en/articles/18347760-reporting
- https://tryhackme.com/path/outline/presecurity
- https://tryhackme.com/path/outline/soclevel1
- https://tryhackme.com/path/outline/jrpenetrationtester

**Hack The Box / HTB Academy**
- https://www.hackthebox.com/hacker/hacking-labs
- https://www.hackthebox.com/hacker/pro-labs
- https://www.hackthebox.com/hacker/seasons
- https://help.hackthebox.com/en/articles/7041927-introduction-to-htb-seasons
- https://academy.hackthebox.com/faq
- https://academy.hackthebox.com/academy-for-business
- https://academy.hackthebox.com/preview/certifications/htb-certified-penetration-testing-specialist

**PortSwigger**
- https://portswigger.net/web-security
- https://portswigger.net/web-security/getting-started/index.html
- https://portswigger.net/web-security/learning-paths
- https://portswigger.net/web-security/all-labs
- https://portswigger.net/web-security/mystery-lab-challenge
- https://portswigger.net/web-security/cross-site-scripting/reflected/lab-html-context-nothing-encoded
- https://portswigger.net/web-security/hall-of-fame
- https://portswigger.net/web-security/certification/index.html

**pwn.college**
- https://pwn.college/
- https://pwn.college/dojos
- https://pwn.college/belts
- https://pwn.college/dojo/linux-luminarium
- https://pwn.college/linux-luminarium/hello/
- https://raw.githubusercontent.com/pwncollege/dojo/master/LICENSE

**Wargames and challenge libraries**
- https://overthewire.org/wargames/
- https://overthewire.org/rules/
- https://underthewire.tech/
- https://underthewire.tech/wargames
- https://cylabacademy.org
- https://cylabacademy.org/educators.html
- https://cylabacademy.org/updates/2026-12-01-step-by-step-hints.html
- https://guyinatuxedo.github.io/
- https://ropemporium.com/
- https://ropemporium.com/guide.html
- https://cryptohack.org/
- https://cryptohack.org/faq/

**Blue team**
- https://letsdefend.io/
- https://letsdefend.io/soc-analyst-skill-assessment
- https://blueteamlabs.online/
- https://securityblue.team/
- https://securityblue.team/certifications/blue-team-level-1
- https://cyberdefenders.org/
- https://cyberdefenders.org/certifications/certified-cyberdefender-level1/

**Enterprise, range, classroom**
- https://www.immersivelabs.com/
- https://www.immersivelabs.com/solutions/labs
- https://www.rangeforce.com/
- https://www.rangeforce.com/platform
- https://www.sans.org/cyber-ranges/
- https://www.sans.org/cyber-ranges/skills-quest/
- https://pentesterlab.com/

**Targets and open apps**
- https://www.vulnhub.com/
- https://owasp.org/www-project-juice-shop/
- https://pwning.owasp-juice.shop/companion-guide/latest
- https://pwning.owasp-juice.shop/companion-guide/latest/part1/challenges.html
- https://pwning.owasp-juice.shop/companion-guide/latest/part4/trainers.html
- https://pwning.owasp-juice.shop/companion-guide/latest/part5/cheat-detection.html
- https://owasp.org/www-project-webgoat/
- https://github.com/WebGoat/WebGoat

**Internal references**
- `plan/lab-catalog.md`
- `plan/lab.md`
- `plan/features.md`
- `plan/roadmap.md`
- `research/upstream/seed-labs-analysis.md`
