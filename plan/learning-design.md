# Learning design

## Learning loop

Brief → recon → concept → exploit → evidence → patch/detect → review → replay.

- **Brief** — target, concept, objectives, prerequisites, time.
- **Recon** — identify the service and version with normal tools.
- **Concept** — the vulnerable code/configuration and the patch diff.
- **Exploit** — run the lab exploit; observe the result.
- **Evidence** — capture the proof, screenshots, transcript and hashes.
- **Patch/detect** — apply the fix and the detection signature; re-run and fail.
- **Review** — read the transcript, code and solution.
- **Replay** — reset the target, fresh run id, keep the old record.

## Integrate

- Concept pages keyed by `concept_id`.
- Hint ladder: nudge → specific clue → method → full solution.
- Module assessment with a rubric, not a binary pass.
- Investigation/blue-team labs with evidence and timeline.
- Structured review bundle for a teacher/mentor.
- Prerequisite graph and recommendations by skill, time and concept.
- Transfer/retest variants: same concept, different target.
- Find/Fix code review exercises.
- Local class pack: instructor distributes a pack, receives review bundles.
- Transparent independence signals (hints used, attempts, time), no toxic
  gamification.

## Avoid or defer

- Leaderboards, streaks and leagues.
- Public writeup marketplace.
- Multi-tenant/SaaS ranges.
- Certification/proctoring.
- An AI tutor that gives the answer instead of a hint.

## Teacher workflow

Pack → student run → review bundle → feedback → grade → retest.

The review bundle is read-only, HTML + JSON, no executable lab content,
redacted by default; full evidence only if explicitly included. No upload.

## Search and recommendation

Labs are searchable by `concept_id`, track, tier, prerequisite, time, tool, CVE
and destructive flag. A recommended path orders them and marks the next lab.

## Licensing

Ideas are reusable; expression is not. SEED is CC BY-NC-SA and link-only;
pwn.college content is non-commercial; OverTheWire is all rights reserved;
Juice Shop code is MIT but its guide is CC BY-NC-ND; WebGoat is GPL-2.0.
See `research/learning-platforms-analysis.md`.
