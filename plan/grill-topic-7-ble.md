# Grill session — Topic 7: BLE and WhisperPair

Date: 2026-12-14
Participants: owner, agent

## Carried from previous topics

- Safety Mode applies to normal-app content, not the lab or Metasploit.
- No per-device authorization; `TERMS.md` accepted once.
- BLE is in scope; the pack and lab are separate surfaces.
- The Android WhisperPair engine is not a valid CVE test; the Linux engine is a
  new implementation over BlueZ.

## Settled

- Normal BLE scope: passive scan + GATT explorer + Fast Pair/WhisperPair
  verification; active WhisperPair chain only in intrusive/destructive Safety
  Mode; HFP and full chain in the BLE lab. BLE lab is separate.
- BlueZ stack: `bluer` over D-Bus, with a `GattTransport` trait for simulator
  tests; `zbus` as fallback for BlueZ features `bluer` does not expose.
- WhisperPair levels: passive = Fast Pair model ID + DIS firmware; intrusive =
  connect, one valid KBP write, decrypt/validate response, disconnect before
  bond; destructive = account-key write/full chain/HFP capture only in the lab
  or an owned device.

- Model database: trimmed KU Leuven `device-info.json` + `model_ids.csv`,
  versioned and signed with the app; manual import optional; fail closed when the
  model public key is missing.

- BLE lab: both. A Bumble Fast Pair simulator over TCP, plus an owned
  vulnerable accessory and a patched control. The simulator is recreated by the
  lab; the real device is re-paired/cleaned manually. No bystanders.

- BLE privacy levels: A (default) no account-key persistence, lab-only HFP,
  local file, no upload; B encrypted local account keys, lab-only HFP, no
  upload; C encrypted local keys, normal/lab HFP, optional explicit upload to a
  user-provided TLS endpoint. C requires Destructive mode for normal-device HFP.
  Keys are never logged or uploaded; delete action exists.

## Open

None. Topic 7 is closed.

