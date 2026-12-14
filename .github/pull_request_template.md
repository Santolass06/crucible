## Summary

What changed and why?

## Surface

- [ ] UI / navigation
- [ ] Terminal / runner
- [ ] CVE pack
- [ ] Lab / lab package
- [ ] WiFi / shared adapter
- [ ] BLE / WhisperPair
- [ ] Metasploit
- [ ] Projects / search / reports
- [ ] Toolchain / doctor / updates
- [ ] Docs only

## Proof

- [ ] Test that fails without this change
- [ ] `scripts/test.sh` passes
- [ ] Lean/models gate passes if pure critical logic changed
- [ ] Mutation survivors on the diff are killed or accepted with a reason
- [ ] Real screenshot / accessibility snapshot for UI changes
- [ ] Hardware/lab test notes if relevant

## Safety and data

- [ ] No personal data, MACs, SSIDs, hostnames, tokens or private paths
- [ ] Safety Mode / target scope respected
- [ ] No per-action consent prompt added
- [ ] No malware, persistence on real devices, credential exfiltration or autonomous propagation
- [ ] Lab content has vulnerable/patched twins, reset and isolation

## Notes

Anything reviewers should know, including deferred work.
