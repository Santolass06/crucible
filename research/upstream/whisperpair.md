# WhisperPair / BLE Fast Pair: Android implementation review and Linux architecture

Status: research report, 2026-12-13.
Upstream analysed: `zalexdev/strykerapp` at commit `7590566` (2026-10-17, GPL-3.0),
files under `app/src/main/java/com/zalexdev/stryker/wpair/` plus the related
layouts, strings, manifest, dashboard and drawer entries.
External cross-check: Google Fast Pair specification, the WhisperPair paper
(IEEE S&P 2026), and the official KU Leuven Linux harness.
No BLE scanning, pairing, or attack was performed while writing this report.

---

## 0. Executive summary

The Android module is a working demo of the WhisperPair idea, not a
spec-compliant Fast Pair implementation. Its UI, device list, logging and
permission handling are useful reference material. Its protocol core cannot be
ported as-is:

1. The "vulnerability test" writes a 16-byte account-key-style Key-Based
   Pairing (KBP) request with **no public key**, then treats an ATT write
   acknowledgement as proof of vulnerability. The CVE is about a Provider
   accepting an **initial pairing** request (one that carries a 64-byte
   ephemeral public key) while not in pairing mode. A GATT write ACK means the
   ATT server accepted the write, not that the application processed or
   accepted the pairing. The Android verdict is therefore false-positive prone.
2. It generates an ECDH key pair but never uses it. The "shared secret" is a
   zero-padded salt or random bytes, so AES-128-ECB with that key cannot decrypt
   a real Provider response. The response parser then falls back to scanning
   any 6-byte window for something that looks like a MAC address; in practice it
   returns the first six bytes of the ciphertext. Bonding is attempted against a
   random address.
3. The account-key write uses the same fake key and happens after reconnecting,
   when the specification says the session key must be discarded. It cannot work
   on a compliant device; on a permissive one it may only produce another ATT
   ACK.
4. The passkey flow is dead code: `WAITING_PASSKEY` and `WRITING_PASSKEY` are
   never assigned, and the handler decrypts with the fake key. (The 3-byte
   passkey width itself matches the official harness; the spec table's
   `uint32` label is misleading.)
5. The hardcoded model-ID table is unsourced and conflicts with the published
   research table and community lists. Examples: the app maps `0xD446A7` to
   "JBL Tune Beam", while the WhisperPair paper lists `0xD446A7` as Sony
   WH-1000XM5; it maps `0xCD8256` to Sony WF-1000XM4, while community lists use
   `0xCD8256` for Bose NC 700; it maps `0x30018E` to Pixel Buds Pro 2, while the
   paper's Pixel Buds Pro 2 ID is `0xC55C79`. Community sources:
   <https://github.com/John4E656F/fl-BLE_SPAM/blob/main/protocols/fastpair.c>,
   <https://github.com/DiamondRoPlayz/FastPair-Models>.
6. It auto-confirms pairing requests through a high-priority broadcast receiver,
   and it writes up to ten account keys in a "flood". Both are state-changing
   and one is effectively a denial-of-service against the device's account-key
   list.
7. HFP connection uses the hidden `BluetoothHeadset.connect()` API, which a
   third-party app cannot call without a privileged permission. The audio path
   also ignores whether the SCO input was actually selected, so it can record
   the phone's built-in microphone while claiming to record the headset.

The Linux port should implement the public Fast Pair protocol correctly and
borrow only the Android UX. The recommended shape is a Rust core built on
BlueZ (recommended: `bluer`, not `btleplug`), a `GattTransport` abstraction so
the protocol engine is testable without hardware, a sourced model database with
anti-spoofing public keys, a default verification-only mode that sends a valid
initial KBP request and disconnects before bonding, and a separately gated lab
mode for bonding, account-key writes and HFP capture. Realistic effort for a
robust BLE/Fast Pair milestone is 4–6 weeks, not the 6–8 days currently in
`plan/roadmap.md` M5.

---

## 1. The protocol in one page

Fast Pair has two roles:

- **Provider**: the accessory (earbuds, headphones, speaker). It is a GATT
  server and advertises the Fast Pair service UUID `0xFE2C`.
- **Seeker**: the phone or PC. It is a GATT client and initiates pairing.

The normal flow:

1. **Discovery.** A Provider in pairing mode advertises a 3-byte Model ID in
   the `0xFE2C` service data. A Provider that is not in pairing mode but has
   stored account keys advertises a version/flags byte, an Account Key Filter
   (Bloom filter) and a 2-byte salt instead. The Seeker resolves the Model ID
   through Google's backend to get the device name, image, capabilities and the
   model's **Anti-Spoofing public key**.
2. **BLE GATT connection.** The Seeker connects over LE and enables
   notifications on the Key-based Pairing characteristic
   `FE2C1234-8366-4814-8EB0-01DE32100BEA`.
3. **Key-Based Pairing.** The Seeker generates an ephemeral P-256 key pair,
   performs ECDH with the Provider's static Anti-Spoofing public key, hashes the
   shared secret with SHA-256, takes the first 128 bits as the session key `K`,
   and writes:

   ```
   AES-128-ECB(K, [0x00, flags, provider_addr(6), seeker_addr?(6), salt...])
   || ephemeral_public_key(64 bytes, x||y without the 0x04 prefix)
   ```

   The plaintext block is exactly 16 bytes; the optional public key is 64
   bytes, so a full write is 80 bytes. With the default ATT MTU of 23 this
   needs a long write (Prepare/Write/Execute) or an MTU of at least 83.
4. **Provider checks its pairing-mode predicate.** If the public key is present
   and the device is not in pairing mode, the Provider must ignore the write.
   This check is the security boundary that CVE-2025-36911 breaks.
5. **Response.** The Provider decrypts the block with `K`, verifies that it
   contains its own BLE address, and notifies a 16-byte encrypted response:
   type `0x01` + its BR/EDR address + salt, or type `0x02` extended response with
   flags, address count and one or two addresses.
6. **BR/EDR bonding.** The Seeker bonds to the Provider's BR/EDR address using
   Numeric Comparison (Passkey Confirmation). Fast Pair automates the user
   comparison: the Seeker writes its expected 6-digit passkey to the Passkey
   characteristic `FE2C1235-...` (type `0x02` + 3-byte passkey + salt,
   encrypted with `K`); the Provider compares it and notifies its own passkey
   (type `0x03`), which the Seeker compares.
7. **Account key.** After the bond, the Seeker generates a fresh 128-bit
   account key, encrypts `0x04 || 15 random bytes` with `K`, and writes it to
   `FE2C1236-...`. The Provider stores it in its Account Key List. `0xFF` means
   "temporary, do not store". The account key allows subsequent pairing without
   pairing mode and is the primitive behind persistent account binding and
   Find Hub tracking.
8. **Audio.** After bonding, the accessory exposes HFP/HSP. On a phone the phone
   is the HFP Audio Gateway and can open SCO/eSCO to the headset; the headset
   microphone then streams to the phone. HFP is not part of Fast Pair; it is a
   separate Classic profile that becomes usable because the device is bonded.

CVE-2025-36911 (WhisperPair) is the family of implementation failures around
step 4: Providers that do not enforce "only accept a public-key KBP request in
pairing mode". The consequences are silent pairing, audio hijack, microphone
access on models that support calls/voice assistants, and account binding that
can enroll a never-paired accessory into Google's Find Hub network for
location tracking. Google's CVE record (published 2026-01-15, assigner Google
Devices) describes it as a logic error in key-based pairing leading to proximal
information disclosure of conversations and location with no user interaction.
The record lists the affected product as Android / Android kernel, while the
paper's analysis locates the defect in accessory firmware implementations. For
this tool the target is the accessory, not the host. The paper generalises the
issue across 25 accessories from 16 vendors and 17 chipsets and names the attack
WhisperPair.

References:
- <https://developers.google.com/nearby/fast-pair/specifications/characteristics>
- <https://developers.google.com/nearby/fast-pair/specifications/service/gatt>
- <https://developers.google.com/nearby/fast-pair/specifications/service/provider>
- <https://developers.google.com/nearby/fast-pair/specifications/configuration>
- <https://developers.google.com/nearby/fast-pair/specifications/appendix/cryptotestcases>
- <https://whisperpair.eu/whisperpair.pdf>
- <https://github.com/KULeuven-COSIC/WhisperPair>
- <https://cveawg.mitre.org/api/cve/CVE-2025-36911>

---

## 2. Repository map

All paths below are relative to the upstream repository root.

| File | Lines | Responsibility | Key entry points |
|---|---:|---|---|
| `app/src/main/java/com/zalexdev/stryker/wpair/FastPairExploit.java` | 1307 | GATT client, strategy loop, bonding, account-key write, flood | `exploit()`, `writeAccountKeyDirect()`, `floodAccountKeys()`, `gattCallback` |
| `.../wpair/VulnerabilityTester.java` | 209 | Write-only "CVE test" | `testDevice()`, `buildTestRequest()` |
| `.../wpair/WpairScanner.java` | 188 | BLE scan and advertisement parsing | `start()`, `parseFastPair()` |
| `.../wpair/FastPairDevice.java` | 144 | Device model and hardcoded model table | `KnownDevices`, `displayName()` |
| `.../wpair/BluetoothAudioManager.java` | 702 | HFP/SCO connect, record, passthrough, AAC encode | `connectAudioProfile()`, `startRecording()`, `startListening()` |
| `.../wpair/WpairFragment.java` | 586 | Screen, permissions, orchestration, consent dialog | `onViewCreated()`, `onMagic()`, `onTest()`, `floodKeys()` |
| `.../wpair/WpairDeviceDialog.java` | 185 | Bottom-sheet actions | `Listener` |
| `.../wpair/WpairDeviceAdapter.java` | 313 | List, filters, stats, status badges | `upsert()`, `rebuildVisible()` |
| `.../wpair/WpairLog.java` | 105 | Per-module log file + in-app broadcast + global log tee | `info()`, `write()` |
| `.../wpair/WpairTerminal.java` | 394 | Live log viewer, filter, copy/share | `readNewLines()` |
| `.../wpair/WpairRecordingsFragment.java` | 232 | Recording list, play, share, delete | `reload()` |
| `app/src/main/res/layout/fragment_wpair_main.xml` | — | Main screen | stats, filters, recycler, FAB |
| `app/src/main/res/layout/dialog_wpair_device_actions.xml` | — | Action sheet | Test / Magic / Write key / Flood / HFP / Live / Record / Terminal |
| `app/src/main/res/layout/fragment_wpair_terminal.xml` | — | Terminal | — |
| `app/src/main/res/layout/fragment_wpair_recordings.xml` | — | Recordings | — |
| `app/src/main/res/layout/item_wpair_device.xml` | — | Device row | — |
| `app/src/main/res/layout/item_wpair_recording.xml` | — | Recording row | — |
| `app/src/main/res/values/strings.xml` | 976–1031 | All `wpair_*` strings | — |
| `app/src/main/AndroidManifest.xml` | 26–37 | Bluetooth, location, audio permissions | — |
| `app/src/main/java/com/zalexdev/stryker/MainActivity.java` | 858, 906 | Drawer route and label | "WhisperPair (BLE)" |
| `app/src/main/java/com/zalexdev/stryker/dashboard/Dashboard.java` | 931 | Dashboard tile | "Whisper" |
| `README.md` | 25 | Feature description | — |
| `app/src/main/res/drawable/wpair.xml` | — | Module icon | used by drawer/dashboard/action sheet |
| `app/src/main/res/drawable/scanner.xml` | — | Scan FAB icon | — |
| `app/src/main/res/drawable/stop.xml` | — | Stop FAB icon | — |

The module is 4,365 lines of Java. Most of it is UI, logging, and Android
lifecycle plumbing; the protocol logic is concentrated in about 300 lines of
`FastPairExploit` plus 200 lines of `VulnerabilityTester`.

---

## 3. What the Android module actually does

### 3.1 Discovery and advertisement parsing

`WpairScanner` uses `BluetoothLeScanner` with a service-data filter for
`0000FE2C-0000-1000-8000-00805F9B34FB`, `SCAN_MODE_LOW_LATENCY`, and
`setReportDelay(0)`. In "all BLE" mode it scans without a filter and reports
every device. A scan is only started on an explicit FAB press; there is no
background scanning.

`parseFastPair()` (`WpairScanner.java:92`) implements three heuristics:

```java
if (data.length == 3 && (firstByte & 0x80) == 0) {
    modelId = hex(data[0..2]);
    pairingMode = true;
} else if ((firstByte & 0x60) != 0) {
    hasAccountKeyFilter = true;
} else if (data.length > 3) {
    if ((firstByte & 0x80) == 0) modelId = hex(data[0..2]);
}
```

These heuristics do not match the specification:

- The discoverable payload is exactly three bytes of Model ID. A 24-bit model
  ID can have the high bit set (for example Bose QC35 II `0xF00000`), so the
  `(firstByte & 0x80) == 0` test rejects valid model IDs and can route them into
  the account-filter branch.
- The non-discoverable payload starts with a version/flags byte (`0x00`), then
  an Account Key Filter TLV (type `0x00` or `0x02`), a salt TLV (type `0x21`),
  and optional battery data. Its length is at least 9 bytes. `(firstByte & 0x60)
  != 0` is false for a compliant account payload (first byte is `0x00`), so
  `hasAccountKeyFilter` is never set correctly; for model IDs with bits 5 or 6
  set it is set incorrectly. The `data.length > 3` branch then treats the first
  three bytes of an account payload as a Model ID, producing a bogus ID such as
  `00 <filter-length/type> <first-filter-byte>`.
- There is no parsing of the Bloom filter, the salt, battery data, or the
  `0xFE2C` version flags, so the app cannot tell "paired and advertising account
  data" from "in pairing mode".
- There is no deduplication of advertisement payload changes, no RSSI history,
  no address-type handling, and no raw advertisement retention. The live list
  replaces the existing device object on every scan result
  (`WpairDeviceAdapter.upsert`), preserving the status in the object while
  progress and the paired set live in separate maps.

Consequences: the "Fast Pair" filter can show bogus model IDs for paired
devices; the "PAIRING" badge is only a length/high-bit guess; and a device whose
Model ID has the high bit set is not recognised as Fast Pair. The hardcoded
`KnownDevices.isKnownVulnerable()` value is not used by the UI at all; status
comes only from the write-ACK test. Because the table is wrong, the "quirks"
are also applied to the wrong vendors: `0xCD8256` is treated as Sony but
community lists use it for Bose NC 700; `0xD446A7` is treated as JBL but the
paper lists it as Sony WH-1000XM5. Only the delay and MTU fields are actually
used; `needsExtendedResponse`, `prefersBrEdrBonding` and `usesRetroactiveFlag`
are dead. The functional damage is small, but the vendor labels and "known
vulnerable" flags are not trustworthy.

### 3.2 GATT service and characteristics

The module uses only four characteristics:

| Name | UUID | Properties (spec) | Used by |
|---|---|---|---|
| Fast Pair service | `0000FE2C-0000-1000-8000-00805F9B34FB` | primary service | all |
| Model ID | `FE2C1233-8366-4814-8EB0-01DE32100BEA` | Read | `onServicesDiscovered` reads it |
| Key-based Pairing | `FE2C1234-8366-4814-8EB0-01DE32100BEA` | Write, Notify | test and exploit |
| Passkey | `FE2C1235-8366-4814-8EB0-01DE32100BEA` | Write, Notify | passkey response handler |
| Account Key | `FE2C1236-8366-4814-8EB0-01DE32100BEA` | Write | account-key write |
| CCCD | `00002902-0000-1000-8000-00805F9B34FB` | descriptor | notification enable |

The specification also defines Additional Data `FE2C1237`, Message Stream PSM
`FE2C1239`, Additional Passkey `FE2C123A`, and FP Device Action `FE2C123B`.
The Android module ignores them. The official Linux harness supports the
deprecated `00001233`–`00001236` UUIDs as well; the Android module does not.

The flow in `onServicesDiscovered` is:

1. Resolve `0xFE2C`.
2. Read `FE2C1233` if present; model ID is stored and used only to choose
   "quirks" (delays and MTU preferences).
3. Find `FE2C1234`, enable notifications, write the KBP request.

There is no generic GATT explorer, no property inspection, no descriptor
enumeration, and no read of Device Information Service firmware revision
(`0x2A26`) or battery characteristics. The Linux expansion should add these.

### 3.3 KBP request construction

`FastPairExploit` defines four strategies (`Strategy` enum) and builds 16-byte
requests in `buildKbpForStrategy()`:

| Strategy | Bytes (coded) | Flags byte | Public key? | Path |
|---|---|---|---|---|
| `RAW_KBP` | `00 11 / addr(6) / salt(8)` | `0x11` | no | Account-key path; Provider tries stored keys |
| `RAW_WITH_SEEKER` | `00 02 / addr(6) / seeker(6) / salt(2)` | `0x02` | no | Account-key path with a seeker address field |
| `RETROACTIVE` | `00 0A / addr(6) / seeker(6) / salt(2)` | `0x0A` | no | Account-key path with a seeker address field |
| `EXTENDED_RESPONSE` | `00 10 / addr(6) / salt(8)` | `0x10` | no | Account-key path; asks for an extended response |

The flag byte is a trap. Google's table labels bit 0 as **MSB**, so its
numbering is MSB-first: bit 0 = `0x80`, bit 1 = `0x40`, bit 2 = `0x20`,
bit 3 = `0x10`, bit 4 = `0x08`, bit 5 = `0x04`. Under that reading:

- `0x11` = bit 3 (retroactive) + bit 7 (reserved), not "bit 0 + bit 4".
- `0x02` = bit 6 (reserved), not "bit 1".
- `0x0A` = bit 4 (BLE Device) + bit 6 (reserved), not "bit 1 + bit 3".
- `0x10` = bit 3 (retroactive), not "bit 4".

Only `0x0A` sets the "BLE Device" bit (bit 4), and it also sets a reserved bit;
none of the values sets the "initiate bonding" bit (bit 1). The byte layouts
assume the seeker-address bits (bit 1 or 3) are set, but under Google's notation
they are not. Community PoCs and the Android app use an LSB-first numbering
(`0x11` = bit 0 + bit 4), which conflicts with Google's "(MSB)" label. The official KU Leuven harness avoids the
ambiguity entirely: its initial request uses flags `0x00` and a public key. The
Linux port should do the same for verification, and validate any other flag
value against the simulator and a real device before using it; do not copy the
Android values.

Every Android request also omits the optional public key. Per the GATT
procedure, when the public key is absent the Provider attempts to decrypt the
block with each stored account key. A random key will not decrypt, so a
compliant Provider ignores the write regardless of pairing mode. The app's test
is not the CVE's initial-pairing test; it is a malformed subsequent-pairing
attempt. Any Provider that returns an ATT success for the write (even if it
discards the payload) is labelled "VULNERABLE".

The "EXTENDED_RESPONSE" name is also misleading: the extended response is a
response type (`0x02`), not a request flag. The code sends `0x10` and waits for
a type-`0x02` notification it can never decrypt.

### 3.4 Crypto: specification vs code

Specification (Google GATT procedure, steps 1–2):

```
K = SHA-256(ECDH(P-256, seeker_private, provider_anti_spoofing_public))[0..16]
encrypted_request = AES-128-ECB(K, plaintext_16)
write = encrypted_request || seeker_public_key_64
```

The Provider derives the same `K` with its Anti-Spoofing private key and the
Seeker's public key. The response and passkey/account-key blocks are encrypted
with the same `K`. `K` is bound to the LE link and must be discarded when the
link disconnects or after the account-key write.

Android code:

- `generateEcdhKeyPair()` (`FastPairExploit.java:1201`) creates a P-256 key pair
  at exploit start. `seekerKeyPair` is stored and never used again. It is never
  serialized into the request.
- `sharedSecret` is set by `saltSecret(salt)` (a 16-byte array with the 8-byte
  salt zero-padded) for `RAW_KBP`/`EXTENDED_RESPONSE`, or by
  `generateRandomSecret()` for the other two strategies.
- `aesEncrypt()`/`aesDecrypt()` use `AES/ECB/NoPadding` with that fake key.
- The account key is `0x04 || 15 random bytes`, which is the correct plaintext
  format, but encrypted with the fake key.
- The passkey response handler expects a 16-byte block, decrypts with the fake
  key, checks `decrypted[0] == 0x03`, and reads a 3-byte big-endian passkey.
  The block format is type `0x02`/`0x03` + a 3-byte passkey + a 12-byte salt;
  the official harness writes the passkey with `writeUIntBE(passkey, 0, 3)`.
  The spec table labels the field `uint32`, but the 3-byte read matches the
  harness. The bugs here are the fake key and the dead state, not the width.

This is not a small bug: no real Provider response can be decrypted, so every
downstream step (BR/EDR address, passkey, account key) operates on garbage.

### 3.5 Response parsing and BR/EDR address extraction

`parseKbpResponse()` (`FastPairExploit.java:685`) attempts:

1. If `data[0] == 0x01`, return bytes 1–6 as a MAC.
2. If `data[0] == 0x02` and length >= 9, read `data[2]` as address count and
   return bytes 3–8.
3. Otherwise AES-decrypt the whole block with `sharedSecret` and check for type
   `0x01`.
4. Otherwise scan every 6-byte window from offset 0 to `len-6` and return the
   first candidate that is not all-zero or all-FF.

`isValidAddress()` only checks the `AA:BB:...` string shape, which every six
bytes satisfy. Step 3 fails because the key is wrong, so step 4 returns the first
six bytes of the encrypted response (offset 0) in almost every case. If the
first byte happens to be `0x01`, it returns bytes 1–6; if it happens to be
`0x02` and the length is at least 9, it interprets `data[2]` as a count and
returns bytes 3–8. Either way the "BR/EDR address" is essentially random.

The app then calls `initiateBonding(providerBrEdrAddress)`, so it tries to bond
to a random address. If the notification never arrives, it falls back to the
BLE address (`gatt.getDevice().getAddress()`), which may be an RPA and may not
be bondable.

### 3.6 Bonding, passkey, account key

`initiateBonding()` (`FastPairExploit.java:744`):

- If already bonded: wait `delayBeforeAccountKey` and write the account key.
- If bonding: wait 30 s for a result.
- If none: `device.createBond()`, with a reflection fallback to the hidden
  `createBond(int transport)` using `TRANSPORT_BREDR`. Hidden-API reflection is
  subject to Android's non-SDK interface restrictions; on recent releases it
  may throw `NoSuchMethodException` or be blocked entirely.

It registers two broadcast receivers:

- `ACTION_BOND_STATE_CHANGED`: on `BOND_BONDED`, waits 500 ms, reconnects, and
  writes the account key; on `BOND_NONE` after `BOND_BONDING`, reports a partial
  success.
- `ACTION_PAIRING_REQUEST`: at `SYSTEM_HIGH_PRIORITY - 1`, auto-confirms
  `PAIRING_VARIANT_PASSKEY_CONFIRMATION` with `setPairingConfirmation(true)`, or
  sets PIN `"0000"` for variant 0, then calls `abortBroadcast()`.

The auto-confirm receiver is a security-sensitive behavior. It bypasses the
user's pairing confirmation for any device whose address matches
`providerBrEdrAddress` or `currentTargetAddress`. Because the address is often
garbage, it can also fail to match the real device; because it is a global
receiver for the app process, it is not scoped to an active lab session. The
passkey write path is incomplete: `State.WRITING_PASSKEY` is checked in the
write callback but never assigned, and the app never enables notifications on
`FE2C1235`, so `handlePasskeyResponse()` cannot be reached even if the Provider
notifies.

`reconnectAfterBonding()` creates a second `BluetoothGattCallback`, connects,
discovers services, and writes the account key after
`delayBeforeAccountKey`. It does **not** redo KBP, re-enable notifications, or
re-derive a session key. The specification says `K` is valid only for the LE
link on which the KBP exchange occurred and must be discarded if that link
disconnects. A reconnect therefore invalidates `K`; a compliant Provider will
ignore the account-key write. The code interprets an ATT success as "Account key
written! Device registered." (`FastPairExploit.java:454`), which is another
false positive. On a Provider that accepts the write without decrypting, the app
can store a garbage key, consume an account-key slot and evict a legitimate key,
while the UI still reports success.

`writeAccountKeyDirect()` and `floodAccountKeys()` repeat a simpler version of
the same flow without bonding. `writeAccountKeyDirect()` also skips the KBP
response: after a successful KBP write it waits a fixed 500 ms and writes the
account key, so it never learns whether the Provider accepted the session key.
`floodAccountKeys(target, 10, ...)` performs ten full connect/KBP/account-key
cycles, one second apart. On a real device with a small Account Key List this
evicts legitimate keys (the spec says the Provider deletes the
least-recently-used key when full). It is a denial-of-service against the
owner's pairing state, not a vulnerability demonstration. Each failed
decryption can also increment the spec's failure counter, so the flood can
trigger the ten-failure, five-minute pairing lockout on top of the key
eviction.

### 3.7 State machine

`FastPairExploit.State`:

```
IDLE
CONNECTING
REQUESTING_MTU
DISCOVERING_SERVICES
READING_MODEL_ID
ENABLING_NOTIFICATIONS
WRITING_KBP_REQUEST
WAITING_KBP_RESPONSE
INITIATING_BONDING
WAITING_PASSKEY     // never assigned
WRITING_PASSKEY     // checked in a write callback, never assigned
WRITING_ACCOUNT_KEY
COMPLETE
```

Transitions are driven by `BluetoothGattCallback` callbacks and `Handler`
delays. Constants: 30 s global timeout, 5 s KBP response timeout, 30 s bonding
timeout, 3 connection attempts, 2 strategy attempts, preferred MTU 83, LE 1M
PHY on API 26+.

Retry behavior:

- Connection failures 8, 19, 22 retry; 133 retries up to 3 attempts;
  other statuses fail.
- KBP write statuses `0x0e`, `0x05`, `0x06`, `0x03` are treated as rejection
  and move to the next strategy. The labels are partly wrong: `0x0e` is ATT
  "Unlikely Error", `0x06` is "Request Not Supported", not "insufficient
  encryption". `0x08` (Insufficient Authorization) and `0x0f` (Insufficient
  Encryption) are missing from this branch even though `VulnerabilityTester`
  handles them.
- GATT status 133 is retried after 500 ms.

There is no foreground service. The operation lives in the fragment's process;
navigating away, process death, or a configuration change can cancel or leak the
GATT connection. The Android app relies on `Handler`/`Looper` for all timing,
including fixed 500 ms/1000 ms/5000 ms delays. The Linux port should await
events and use one shared timeout budget, not fixed sleeps.

### 3.8 The vulnerability tester

`VulnerabilityTester.testDevice()` (`VulnerabilityTester.java:55`):

1. Connect LE, discover services.
2. Require `0xFE2C` and `FE2C1234`; otherwise `ERROR`.
3. Build `00 11 | address(6) | random salt(8)` (same as `RAW_KBP`, no public
   key).
4. Write it with `WRITE_TYPE_DEFAULT`.
5. On `onCharacteristicWrite`: `GATT_SUCCESS` → `VULNERABLE`; `0x0e`, `0x08`,
   `0x0f`, `0x03` → `PATCHED`; anything else → `PATCHED`.
6. No notification is awaited, no model ID is read, no ECDH is performed, and
   no response is decrypted.

This is the single most important correctness issue to fix in the Linux port.
The official test (KU Leuven harness `testPairingStatePredicate`) does the
opposite:

- Fetch the model's Anti-Spoofing public key.
- Generate an ephemeral P-256 key pair and derive `K`.
- Build a valid **initial** request with flags `0x00` and a 64-byte public key.
- Enable notifications, write 80 bytes, and wait for a notification.
- The harness treats a notification as the vulnerability signal (it decrypts
  only when continuing to bond). A robust port should decrypt and validate the
  response before calling it vulnerable; that is what section 5.8 does.
- Bonding and account-key writes are separate options, default off.

The official harness also explicitly warns that checking the predicate on a
device that is in pairing mode produces false positives. The Android app has no
"is the device in pairing mode?" signal beyond the 3-byte advertisement guess.
Even a compliant Provider may count each failed probe; the spec says ten
failures within five minutes cause it to reject all new requests until the
counter resets. A verification tool must not spam probes.

### 3.9 HFP audio path

`BluetoothAudioManager`:

- Obtains `BluetoothHeadset` and `BluetoothA2dp` profile proxies via
  `getProfileProxy()`.
- `connectAudioProfile()` uses reflection to call the hidden
  `BluetoothHeadset.connect(BluetoothDevice)`. On failure it reports
  `HFP_PERMISSION_DENIED` or `HFP_MANUAL_REQUIRED`; the UI then tells the user
  to pair manually in Bluetooth settings.
- `startRecording()` sets `AudioManager.MODE_IN_COMMUNICATION`, calls
  `startSco()` (`setCommunicationDevice(TYPE_BLUETOOTH_SCO)` on Android 12+,
  else `startBluetoothSco()`/`setBluetoothScoOn(true)`), waits a fixed 1 s,
  creates `AudioRecord` with `MediaRecorder.AudioSource.VOICE_COMMUNICATION`
  at 16 kHz mono PCM16, calls `routeRecordToScoInput()`, and records to a
  `.pcm` file. On stop it converts PCM to AAC/M4A with `MediaCodec` (AAC-LC,
  128 kbps) and `MediaMuxer`.
- `startListening()` uses the same SCO setup, an `AudioRecord` and an
  `AudioTrack`, routes playback to `TYPE_BUILTIN_SPEAKER`, and loops
  record→play. This is the "live listen" feature.
- `registerScoReceiver()` listens for `ACTION_SCO_AUDIO_STATE_UPDATED`,
  `BluetoothHeadset.ACTION_CONNECTION_STATE_CHANGED` and
  `ACTION_AUDIO_STATE_CHANGED`, and stops recording/listening when SCO drops.

Problems:

- The hidden `BluetoothHeadset.connect()` is a system API; a normal app cannot
  call it. Without a system signature or a privileged permission such as
  `MODIFY_PHONE_STATE`, the reflection call throws `SecurityException`. The
  "full chain" is therefore not automatic on stock Android; the app's own
  strings admit this (`wpair_hfp_manual_msg`: "Android blocks programmatic HFP
  connect"). The README's "HFP audio capture" claim is conditional on the user
  manually connecting the device first.
- `routeRecordToScoInput()` ignores the boolean return value of
  `AudioRecord.setPreferredDevice()`. If no SCO input exists, `AudioRecord` uses
  the default input, which is usually the phone's built-in microphone. The app
  then records the room while claiming to record the headset. This is the most
  serious privacy bug in the module. The Linux port must verify the actual
  routed source, not just request it.
- Fixed 1 s waits for SCO are racy; the code should await the SCO state or the
  PipeWire node state.
- No audio focus, no foreground service, no persistent recording indicator
  beyond the app UI, no duration/size cap, no auto-delete, and recordings are
  written to `getExternalFilesDir()/wpair-recordings` in M4A. The share sheet
  can export them.
- `connectAudioProfile()` checks `getBondState() == BOND_BONDED` and otherwise
  tells the user to run the exploit first, but the exploit's bond may be with a
  random address (see 3.5), so this often fails.

### 3.10 Logging, UI and safety

- `WpairLog` writes `filesDir/wpair-logs/wpair.log` as
  `HH:mm:ss.SSS [TAG] [host] body`, flushes every line, and broadcasts an
  in-app intent. It also tees to the global `LogStore`, which masks MAC
  addresses; `wpair.log` does **not** mask them. The terminal, copy, and share
  actions expose full MAC addresses and device names.
- The log file has no size cap or rotation. `WpairTerminal` keeps 5,000 lines in
  memory and reopens the file on each update, skipping to the last offset;
  acceptable for a demo, not for long sessions.
- The one-time disclaimer ("Authorized testing only") is stored in
  `SharedPreferences` and shown once. There is no per-device or per-action
  consent. "Magic", "Write key", "Flood", "Live" and "Record" are one tap away
  after the global dialog. `Magic` is enabled for any Fast Pair device that is
  not marked `PATCHED`, including `NOT_TESTED`; the full chain does not require
  a prior verification result. In the action sheet, "Write key", "Flood",
  "Live" and "Record" are always enabled; only the list-row buttons have any
  status-based gating.
- The device action sheet labels the full chain "Magic" and the destructive
  account-key loop "Flood". These labels hide the effects. The Linux UI should
  name the effects explicitly.
- The scanner's "all BLE" mode collects every nearby MAC address with no
  retention policy and no privacy notice beyond the global disclaimer.
- `WpairRecordingsFragment` can play, share and delete recordings. There is no
  encryption at rest and no audit trail.

### 3.11 Verdict on the Android implementation

Useful to keep:

- Screen structure: stats, filters, device list, action sheet, terminal,
  recordings.
- Status model: not tested / testing / vulnerable / patched / error, plus a
  separate "paired" flag.
- Log streaming and per-device progress.
- Permission flow and Bluetooth-disabled handling.
- The general UX of picking a device and running a bounded action.

Do not port:

- The fake crypto, the no-public-key KBP request, the write-ACK verdict, the
  brute-force address extraction, the reconnect-then-account-key flow, the
  dead passkey flow, the hardcoded model table, the global pairing auto-confirm,
  the flood, or the unverified audio routing.

---

## 4. Android API dependencies and Linux/BlueZ equivalents

The table groups APIs by function. "BlueZ" means the D-Bus API exposed by
`bluetoothd`; "bluer" is the Rust binding recommended in section 5.

### 4.1 Discovery and advertisement

| Android API (where used) | Linux / BlueZ equivalent | Notes |
|---|---|---|
| `BluetoothManager.getAdapter()` (`FastPairExploit`, `VulnerabilityTester`, `WpairFragment`) | `bluer::Session::default_adapter()`; `org.bluez.Adapter1` | Select `hciX` explicitly when multiple adapters exist. |
| `BluetoothAdapter.isEnabled()` | `Adapter1.Powered`; `rfkill` | `bluer` can power the adapter; `rfkill` unblock may need the helper. |
| `BluetoothLeScanner.startScan/stopScan` (`WpairScanner`) | `Adapter1.SetDiscoveryFilter` + `StartDiscovery`/`StopDiscovery`; `bluer::Adapter::discover_devices` | `StartDiscovery` is BR/EDR+LE; set `Transport=le` for LE-only. |
| `ScanSettings.SCAN_MODE_LOW_LATENCY`, `setReportDelay(0)` | `DiscoveryFilter`/`Monitor`; kernel scan parameters | No direct app-level scan mode; BlueZ/kernel aggregates. |
| `ScanFilter.setServiceData(0xFE2C, mask)` | app-side filter on `Device1.ServiceData`; `DiscoveryFilter.UUIDs`; `Monitor` patterns | BlueZ filters UUIDs, not arbitrary service data; filter in Rust. |
| `ScanCallback.onScanResult/onBatchScanResults/onScanFailed` | `AdapterEvent::DeviceAdded`, `DeviceEvent::PropertyChanged`, `MonitorEvent`; error stream | `bluer` exposes streams; handle adapter removal/hotplug. |
| `ScanRecord.getServiceData()` | `Device1.ServiceData` (map of UUID → bytes); raw AD parse | `bluer::Device::service_data()`; `MonitorEvent` may include raw adv. |
| `ScanRecord.getManufacturerData()` | `Device1.ManufacturerData` | Same. |
| `ScanResult.getRssi()`, `getTxPower()` | `Device1.RSSI`, `Device1.TxPower`; `MonitorEvent` RSSI | RSSI is updated per advertisement; store history. |
| `ScanResult.getDevice().getAddress()` | `Device1.Address`, `Device1.AddressType` | RPA vs identity; use the advertisement address for KBP. |
| `ParcelUuid` | `uuid::Uuid` | `bluer::Uuid`. |
| `BluetoothAdapter.getAddress()` (`seekerAddress()`) | `Adapter1.Address` | Android returns `02:00:00:00:00:00` on modern versions; Linux returns the public adapter address. |

### 4.2 GATT client

| Android API | Linux / BlueZ equivalent | Notes |
|---|---|---|
| `BluetoothDevice.connectGatt(ctx, autoConnect, cb, TRANSPORT_LE, PHY_LE_1M_MASK)` | `Device1.Connect()`; `bluer::Device::connect()` | `Device1.Connect` may choose BR/EDR or LE; for GATT ensure the LE bearer. |
| `BluetoothGatt.discoverServices()` | `Device1.ServicesResolved`; `Device::services()` | Wait for `ServicesResolved=true`; BlueZ resolves GATT automatically on connect. |
| `BluetoothGatt.getService(uuid)` / `getCharacteristic(uuid)` | `GattService1` / `GattCharacteristic1` objects from `GetManagedObjects`; `bluer::gatt::remote` | Resolve by UUID, never by object path. |
| `BluetoothGatt.readCharacteristic()` | `GattCharacteristic1.ReadValue(options)`; `Characteristic::read()` | Returns `Vec<u8>`; handle `org.bluez.Error.NotPermitted`, `NotSupported`. |
| `BluetoothGatt.writeCharacteristic()` | `GattCharacteristic1.WriteValue(value, options)`; `Characteristic::write()` | `type` option: `request`, `command`, `reliable`. |
| `setCharacteristicNotification()` + CCCD write | `GattCharacteristic1.StartNotify()` / `StopNotify()`; `Characteristic::notify()` | BlueZ writes the CCCD internally; wait for `Notifying=true`. |
| `onCharacteristicChanged()` | notify stream / `PropertiesChanged` | Use a bounded channel; drop old advertisements, not KBP notifications. |
| `BluetoothGattDescriptor` | `GattDescriptor1.ReadValue/WriteValue`; `bluer` descriptor API | Only needed for non-standard descriptors. |
| `requestMtu(83)` | no D-Bus MTU request; kernel/BlueZ negotiates | `Characteristic::write_io().mtu()` reports the actual MTU; long writes are handled by BlueZ. |
| `BluetoothGattCallback` | async futures/streams; `DeviceEvent` | Model as an event enum; test without hardware. |
| `BluetoothGatt.disconnect()/close()` | `Device1.Disconnect()`; `Device::disconnect()`; `Adapter1.RemoveDevice` | Always clean up; BlueZ may keep the device object cached. |
| `BluetoothProfile.STATE_CONNECTED/DISCONNECTED` | `Device1.Connected`; `DeviceEvent::PropertyChanged` | Also `ServicesResolved`. |

### 4.3 Bonding and pairing

| Android API | Linux / BlueZ equivalent | Notes |
|---|---|---|
| `BluetoothDevice.createBond()` | `Device1.Pair()`; `bluer::Device::pair()` | Requires an agent. |
| hidden `createBond(int transport)` (`tryCreateBondWithTransport`) | `Device1.Pair()` plus bearer selection | No transport argument; use `ConnectProfile`/adapter filter. |
| `getBondState()`, `ACTION_BOND_STATE_CHANGED` | `Device1.Paired` + `PropertiesChanged`; `DeviceEvent` | `bluer` exposes `is_paired()`. |
| `ACTION_PAIRING_REQUEST`, `setPairingConfirmation()`, `setPin()` | `Agent1.RequestConfirmation`, `RequestPasskey`, `RequestPinCode`; `bluer::agent::Agent` | Register a **scoped** agent only during a lab run; never auto-accept globally. |
| `BluetoothDevice.TRANSPORT_LE/BREDR`, `PHY_LE_1M_MASK` | `Device1.Connect` bearer choice; `Adapter1.SetDiscoveryFilter.Transport`; `ConnectProfile` | BlueZ chooses the bearer; verify with `btmon`. |
| `BluetoothAdapter.getRemoteDevice(address)` | `Adapter1` device lookup; `Adapter::device(Address)` | Address parsing/validation in Rust (`bluer::Address`). |
| Pairing variant constants | `Agent1` method + passkey type | Numeric Comparison is `RequestConfirmation`. |

### 4.4 Audio / HFP

| Android API | Linux / BlueZ equivalent | Notes |
|---|---|---|
| `BluetoothHeadset` proxy, hidden `connect()` | `Device1.ConnectProfile("0000111E-...")`; HFP is handled by PipeWire/BlueALSA | The Linux app should not implement HFP signalling unless using the fallback in 5.10. |
| `BluetoothA2dp` proxy | A2DP profile; PipeWire `a2dp-sink`/`a2dp-source` | Not needed for capture, but useful for diagnostics. |
| `AudioManager.setMode(MODE_IN_COMMUNICATION)` | PipeWire/WirePlumber profile policy | No direct app API; select the HFP profile. |
| `AudioManager.startBluetoothSco()/setBluetoothScoOn()` | PipeWire HFP AG/HF role; `pactl set-card-profile`; `wpctl` | PipeWire manages SCO. |
| `AudioManager.setCommunicationDevice(TYPE_BLUETOOTH_SCO)` | `pactl`/`wpctl` routing; `pw-record --target` | Verify the actual source. |
| `AudioRecord` + `VOICE_COMMUNICATION` | `pw-record`/`parec` from `bluez_input.*`; `arecord` with BlueALSA | 16 kHz mono for mSBC; 8 kHz for CVSD. |
| `AudioTrack` + `TYPE_BUILTIN_SPEAKER` | `pw-play`/`paplay` to the default sink; PipeWire loopback | Explicit "monitor" consent; cap volume. |
| `AudioDeviceInfo.TYPE_BLUETOOTH_SCO` | PipeWire node properties (`device.api=bluez5`, `api.bluez5.address`, `api.bluez5.profile`) | Check `pactl -f json list sources`. |
| `MediaCodec` AAC-LC + `MediaMuxer` MP4 | `ffmpeg`/`gst-launch`; or store WAV/FLAC | Avoid a codec dependency; WAV is enough for evidence. |
| `MediaPlayer` | `pw-play`/`ffplay`; Tauri asset protocol | Playback of recordings. |
| `ACTION_SCO_AUDIO_STATE_UPDATED` | PipeWire node state; `pactl subscribe`; `pw-mon` | No direct D-Bus SCO event. |
| `BluetoothHeadset.ACTION_CONNECTION_STATE_CHANGED` | `Device1.Connected`/profile state; PipeWire card | Also `Device1.ServicesResolved`. |

### 4.5 Storage, UI, permissions, crypto

| Android API | Linux / Tauri equivalent | Notes |
|---|---|---|
| `SharedPreferences` | SQLite `settings` table; Tauri store plugin | Use one settings store. |
| `SQLiteOpenHelper` / `LogStore` | `rusqlite` (bundled SQLite) or `sqlx`; JSONL logs | SQLite for queries/evidence; JSONL for streaming. |
| `File`, `FileOutputStream`, `FileInputStream` | `std::fs`; XDG data/cache dirs | App-private directory; no broad storage permission. |
| `FileProvider`, `Intent.ACTION_SEND` | Tauri dialog/opener; explicit export path | Redaction preview before export. |
| `ClipboardManager` | Tauri clipboard plugin | Redact by default. |
| `Handler`, `Looper`, `postDelayed` | `tokio::time`, `select!`, cancellation token | No fixed sleeps; one shared timeout budget. |
| `BroadcastReceiver` (in-app) | `tokio::sync::broadcast`; Tauri events | Typed event enum. |
| `Build.VERSION.SDK_INT` | BlueZ version, kernel feature detection | Query `bluetoothd --version`, `btmgmt info`. |
| Runtime permissions (`BLUETOOTH_SCAN`, `BLUETOOTH_CONNECT`, `ACCESS_FINE_LOCATION`, `RECORD_AUDIO`) | D-Bus policy; `bluetooth` group; PipeWire access; explicit consent token | No OS prompt; the app must gate itself. |
| `Manifest.permission.MODIFY_AUDIO_SETTINGS` | PipeWire/WirePlumber config | No app-level permission. |
| hidden `MODIFY_PHONE_STATE` (HFP connect) | not applicable; `ConnectProfile`/PipeWire | Do not rely on hidden APIs. |
| `WRITE_EXTERNAL_STORAGE`, `MANAGE_EXTERNAL_STORAGE` | XDG dirs; no broad storage | Avoid `MANAGE_EXTERNAL_STORAGE` equivalents. |
| `Settings.ACTION_BLUETOOTH_SETTINGS`, `ACTION_REQUEST_ENABLE` | `bluetoothctl`, desktop settings, `rfkill` | Do not enable the radio silently. |
| `Toast`, `MaterialAlertDialog`, `RecyclerView`, `BottomSheetDialogFragment` | React components; Tauri window | Port the visual language, not the classes. |
| `StrykerLog`, `LogStore` | `tracing` + SQLite/JSONL; redaction layer | One redaction policy for all logs. |
| `SecureRandom` | `rand::rngs::OsRng` | Use OS entropy. |
| `KeyPairGenerator("EC")` + `ECGenParameterSpec("secp256r1")` | `p256::SecretKey::random(&mut OsRng)` | Validate public keys are on the curve. |
| `Cipher("AES/ECB/NoPadding")` | `aes` + `ecb` crates; `Aes128::encrypt_block` | Single block, no padding. |
| `MessageDigest("SHA-256")` (not used directly) | `sha2::Sha256` | For KDF and Bloom filter. |

### 4.6 Library choice: `bluer` vs `btleplug` vs `zbus`

ADR-004 currently says "likely through `btleplug` for scan/GATT and
`zbus`/BlueZ for Fast Pair specifics". The research suggests changing that:

| Option | Strengths | Gaps for this feature |
|---|---|---|
| `bluer` 0.17.x | Official BlueZ Rust binding; adapter selection; discovery; passive advertisement monitor; GATT client; pairing agent; RFCOMM/L2CAP; async/tokio | Linux-only (fine); requires BlueZ/`bluetoothd`; API is larger; agent/GATT re-entrancy needs a spike |
| `btleplug` 0.11.x | Cross-platform central API; simple scan/GATT; good for a portable BLE page | Does not expose a BlueZ pairing agent or explicit MTU negotiation; limited raw advertisement control; hides BlueZ specifics; bonding is OS/BlueZ-dependent |
| `zbus` + generated BlueZ proxies | Maximum control; no extra abstraction; can call any BlueZ method | More code; must implement object management, properties, signals, agent, error mapping |
| `bluez-async` | Tokio wrapper around BlueZ D-Bus; GATT client | Less active; fewer features than `bluer`; still need an agent for pairing |

Qt Bluetooth is the other plausible native option (`QLowEnergyController`,
`QLowEnergyService`, `QLowEnergyCharacteristic`). It is a solid BLE central API,
but it hides the BlueZ agent and does not give the passkey/confirmation control
this feature needs without dropping to D-Bus or BlueZ internals. It would also
add a C++/QML stack next to the Tauri/React UI. It is a reasonable choice for a
standalone Qt BLE utility, not for this port.

Recommendation: use `bluer` with the `bluetoothd`, `rfcomm`, `l2cap` and
`serde` features. Keep a `GattTransport` trait so the protocol engine does not
depend on `bluer` directly; this also makes the engine testable with a mock or a
simulator. Use `zbus` only if a specific BlueZ method is not exposed by `bluer`
or if the agent callback cannot safely perform GATT writes.

Version notes as of 2026-12: `bluer` 0.17.4 (2025-06-06) requires Rust 1.75 and
tokio; BlueZ 5.88 is installed on the reference host; PipeWire 1.6.12 and
WirePlumber 0.5.19 are present. `bluer`'s device API includes
`connect_profile`, `pair`, `services`, `address_type`, `service_data`,
`manufacturer_data`, `rssi`, `tx_power`, and `Agent` callbacks for
`request_confirmation`, `request_passkey`, `request_pin_code`, and
`request_authorization`.

References:
- <https://docs.rs/bluer/latest/bluer/>
- <https://docs.rs/btleplug/latest/btleplug/>
- <https://bluez.readthedocs.io/en/latest/gatt-api/>
- <https://bluez.readthedocs.io/en/latest/device-api/>
- <https://bluez.readthedocs.io/en/latest/agent-api/>
- <https://bluez.readthedocs.io/en/latest/profile-api/>

---

## 5. Proposed Linux architecture

### 5.1 Stack and process model

- Tauri 2 + React 19 + TypeScript frontend; Rust backend.
- One Rust process plus the existing `stryker-helper` for privileged actions.
- No root for BLE scan, GATT, or pairing: the D-Bus policy on the owner's
  machine allows a normal user to send to `org.bluez`
  (`/usr/share/dbus-1/system.d/bluetooth.conf`). Root is only needed for
  `btmon`/HCI diagnostics, `rfkill` if the radio is blocked, and possibly SCO
  sockets if the HFP fallback is implemented.
- Do not run BLE operations in the WiFi attack namespace. Bluetooth is a
  separate radio; use a dedicated adapter and keep the WiFi isolation invariant.

### 5.2 Module layout

```
src-tauri/src/
  ble/
    mod.rs            # Tauri commands, state, event fan-out
    adapter.rs        # BlueZ session, adapter selection, power, doctor
    scanner.rs        # discovery, adv monitor, dedup, history
    adv.rs            # AD structure parser, Fast Pair service-data parser
    gatt.rs           # GattTransport trait + bluer implementation
    fastpair/
      mod.rs
      model_db.rs     # model metadata, public keys, sources, validation
      kbp.rs          # KBP encode/decode, ECDH, AES, passkey, account key
      engine.rs       # state machine, events, actions, retries, cancel
      verify.rs       # verification-only flow
      lab.rs          # bond/passkey/account-key flow
    hfp.rs            # PipeWire/BlueALSA discovery, capture, source checks
    store.rs          # SQLite schema, queries, retention
    log.rs            # tracing, JSONL, redaction, UI events
    safety.rs         # consent scopes, lab session, audit
  bin/stryker-helper.rs
  bin/fp-provider-sim.rs  # test-only Fast Pair Provider emulator
```

Frontend:

```
src/features/ble/
  BlePage.tsx
  DeviceList.tsx
  DeviceDetail.tsx
  GattExplorer.tsx
  FastPairPanel.tsx
  LabModeDialog.tsx
  HfpPanel.tsx
  AdvHistory.tsx
  EvidenceView.tsx
```

Android-to-Linux mapping:

| Android class | Linux counterpart | Notes |
|---|---|---|
| `WpairScanner` | `ble/scanner.rs` + `ble/adv.rs` | Add advertisement history, TLVs, RPA handling |
| `VulnerabilityTester` | `ble/fastpair/verify.rs` | Replace write-ACK with spec-compliant KBP + notification |
| `FastPairExploit` | `ble/fastpair/engine.rs`, `kbp.rs`, `lab.rs` | Split state machine, crypto, and lab chain |
| `BluetoothAudioManager` | `ble/hfp.rs` | PipeWire/BlueALSA; source verification |
| `FastPairDevice` + `KnownDevices` | `ble/fastpair/model_db.rs` + `store.rs` | Sourced, versioned model DB |
| `WpairFragment` | `src/features/ble/BlePage.tsx` | React UI, no `useEffect` |
| `WpairDeviceDialog` | `FastPairPanel.tsx` + `LabModeDialog.tsx` | Explicit labels and consent |
| `WpairDeviceAdapter` | `DeviceList.tsx` | |
| `WpairLog` | `ble/log.rs` | Structured logging + redaction |
| `WpairTerminal` | `src/features/logs/Terminal.tsx` | Shared log/terminal component |
| `WpairRecordingsFragment` | `HfpPanel.tsx` + recordings store | Keep/delete/share with redaction |

### 5.3 Tauri commands and events

Commands (all async, all cancellable):

| Command | Purpose | Gate |
|---|---|---|
| `ble_adapters()` | List adapters, capabilities, BlueZ version | none |
| `ble_scan_start(mode)` | `fastpair` (default), `all`, `targeted` | explicit user action |
| `ble_scan_stop()` | Stop discovery/monitor | none |
| `ble_devices()` | Current device list + last advertisement | none |
| `ble_device_detail(address)` | Properties, adv history, GATT cache | none |
| `ble_gatt_explore(address)` | Connect and enumerate services/characteristics | user selected device |
| `ble_gatt_read(address, uuid)` | Read a characteristic | GATT explorer scope |
| `ble_gatt_write(address, uuid, bytes)` | Write a characteristic (generic tool) | explicit write confirmation |
| `fp_model_lookup(model_id)` | Local DB; optional remote fetch | none / setting |
| `fp_verify(address)` | Verification-only KBP probe | per-device consent |
| `fp_lab_start(address, scopes)` | Bond/passkey/account-key chain | lab session |
| `fp_lab_cancel()` | Cancel and clean up | none |
| `hfp_connect(address)` | Connect HFP profile / select card profile | lab session + HFP scope |
| `hfp_record_start(address)` | Start capture with source verification | HFP scope + record consent |
| `hfp_record_stop()` | Stop and finalize | none |
| `hfp_monitor_start/stop()` | Optional passthrough | HFP scope + playback consent |
| `evidence_export(run_id, format)` | JSON/Markdown with redaction | none |
| `lab_session_grant(address, scopes)` | Create a short-lived consent token | typed confirmation |
| `lab_session_revoke()` | Drop tokens, stop tasks | none |

Events:

- `ble://advertisement` — normalized advertisement (throttled).
- `ble://device` — device property change.
- `fp://progress` — stage, message, elapsed.
- `fp://notification` — decoded KBP/passkey notification (redacted).
- `hfp://state` — profile, node, codec, source address.
- `log://line` — structured log line.
- `task://state` — running/cancelled/done.

Use a per-run correlation ID in every event and log line.

### 5.4 Data model and retention

SQLite schema (minimum):

```sql
CREATE TABLE adapter_session (
  id INTEGER PRIMARY KEY,
  hci TEXT NOT NULL,
  bluez_version TEXT,
  kernel TEXT,
  started_at INTEGER NOT NULL,
  ended_at INTEGER
);

CREATE TABLE device (
  id INTEGER PRIMARY KEY,
  address TEXT NOT NULL,
  address_type TEXT,
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  name TEXT,
  alias TEXT,
  vendor TEXT,
  model_id INTEGER,
  paired INTEGER NOT NULL DEFAULT 0,
  owned INTEGER NOT NULL DEFAULT 0,
  notes TEXT
);

CREATE TABLE advertisement (
  id INTEGER PRIMARY KEY,
  device_id INTEGER NOT NULL REFERENCES device(id),
  ts INTEGER NOT NULL,
  rssi INTEGER,
  tx_power INTEGER,
  connectable INTEGER,
  scannable INTEGER,
  service_data_json TEXT,
  manufacturer_data_json TEXT,
  uuids_json TEXT,
  raw_hex TEXT
);

CREATE TABLE gatt_cache (
  device_id INTEGER NOT NULL REFERENCES device(id),
  service_uuid TEXT NOT NULL,
  characteristic_uuid TEXT NOT NULL,
  properties_json TEXT,
  last_seen INTEGER NOT NULL,
  PRIMARY KEY (device_id, service_uuid, characteristic_uuid)
);

CREATE TABLE model (
  model_id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  vendor TEXT,
  device_type TEXT,
  features_json TEXT,
  public_key_hex TEXT,
  source TEXT NOT NULL,
  license TEXT,
  fetched_at INTEGER
);

CREATE TABLE test_run (
  id INTEGER PRIMARY KEY,
  device_id INTEGER NOT NULL REFERENCES device(id),
  mode TEXT NOT NULL,
  started_at INTEGER NOT NULL,
  finished_at INTEGER,
  verdict TEXT NOT NULL,
  evidence_json TEXT NOT NULL,
  adapter TEXT,
  bluez_version TEXT,
  consent_id TEXT
);

CREATE TABLE recording (
  id INTEGER PRIMARY KEY,
  device_id INTEGER NOT NULL REFERENCES device(id),
  path TEXT NOT NULL,
  started_at INTEGER NOT NULL,
  duration_ms INTEGER,
  sha256 TEXT,
  consent_id TEXT NOT NULL
);

CREATE TABLE audit_log (
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL,
  action TEXT NOT NULL,
  device_id INTEGER,
  consent_id TEXT,
  result TEXT NOT NULL
);

CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
```

Retention defaults:

- Advertisements: 24 h, then purge; configurable to 7 days.
- Test runs/evidence: keep until the user deletes.
- Recordings: keep only if the user presses "Keep"; otherwise delete on stop.
- Logs: 7 days; audit log append-only until explicit purge.
- MAC addresses: store full address only for the active session; for history,
  store a keyed hash (per-install salt) unless the user opts into full
  addresses. Exports redact by default.

### 5.5 Scanner and advertisement parser

Use both discovery paths:

- `Adapter::discover_devices()` for `DeviceAdded`/`DeviceRemoved` and property
  changes. Set `DiscoveryFilter { transport: Le, uuids: [0xFE2C], .. }` for the
  Fast Pair mode.
- `Adapter::monitor()` for passive advertisements when available; this gives
  per-advertisement RSSI and payload without an active connection and is better
  for history. Register an `OrPatterns` monitor for the `0xFE2C` service data
  and a broad monitor only in "all BLE" mode.

Normalize every advertisement into:

```rust
struct Advertisement {
    address: Address,
    address_type: AddressType,
    rssi: Option<i16>,
    tx_power: Option<i16>,
    connectable: Option<bool>,
    scannable: Option<bool>,
    local_name: Option<String>,
    uuids: Vec<Uuid>,
    service_data: BTreeMap<Uuid, Vec<u8>>,
    manufacturer_data: BTreeMap<u16, Vec<u8>>,
    raw: Vec<u8>,
    seen_at: SystemTime,
}
```

Fast Pair service-data parser:

- If the `0xFE2C` service data is exactly 3 bytes: interpret as a 24-bit
  big-endian Model ID, `discoverable = true`. Do not reject high-bit IDs.
- Otherwise interpret the first byte as version/flags (`0x00` currently), then
  parse TLVs:
  - type `0x00` or `0x02`: Account Key Filter, length in the high nibble.
  - type `0x21`: 2-byte salt.
  - type `0x33`: battery data (show UI, left/right/case levels, charging bits).
  - unknown types: retain raw, do not fail.
- A payload that is neither 3 bytes nor a valid TLV sequence is "Fast Pair
  service data, unknown format"; show raw hex, do not guess a model ID.
- Track whether the payload is discoverable (model ID) or account data
  (filter). The UI must not call an account-data device "in pairing mode".

Bloom filter analysis (read-only, expansion): given a user-supplied account key
and the advertised salt/filter, compute `SHA-256(key || salt)` and test the
eight indices. This lets the user check "is this device advertising my key?"
without extracting anything. A match is probabilistic, not proof; show the
documented false-positive caveat. Never store the key.

Dedup/merge:

- Key devices by address + address type.
- Merge advertisements into a per-device timeline; store a new row only when
  the payload, RSSI bucket, or connectable flag changes.
- Keep last-seen and first-seen; do not create a new device for every RPA
  rotation if the identity can be resolved; otherwise show them as separate
  "random address" entries with a warning.

### 5.6 Model database and anti-spoofing keys

The model ID is public; the anti-spoofing **public key** is needed to run the
real test. Google does not publish a general public-key API for third parties.
Options, in order:

1. **Bundled seed database.** Use the KU Leuven `toolkit-server/device-info.json`
   for the 25 tested models (strip the embedded images; keep `model_id`, name,
   vendor, device type, features, `publicKey`). License: CC BY 4.0. Add
   attribution in `THIRD-PARTY-NOTICES.md`. This is enough for the test devices
   and for reproducing the paper.
2. **Model ID catalog.** Use `model_ids.csv` (2,878 lines including the header,
   CC BY 4.0) for model ID → name/vendor/type. It has no public keys, but it
   prevents the "unknown ID" UX from being useless.
3. **Manual import.** A JSON file with `model_id`, `name`, `vendor`,
   `public_key` (64-byte P-256 point, hex). Validate the point is on the curve;
   reject invalid keys. This is the escape hatch for new devices and for
   researchers who have their own registration.
4. **Optional remote lookup.** The official harness uses the undocumented
   `nearbydevices-pa.googleapis.com` gRPC `NearbyDevicesService/GetObservedDevice`
   with Android GMS headers. It works but is rate-limited, undocumented, and
   subject to Google's terms. If implemented, put it behind a setting, cache
   results, never ship credentials in the repository, and fall back to manual
   import. Do not make the verification feature depend on it.
5. **Fail closed.** If no public key is available, the verification test cannot
   run. Show "model key unavailable" and offer import; never substitute a fake
   key or a write-ACK heuristic.

Model DB rules:

- Source and license per row.
- Versioned seed file with a schema check in CI.
- Conflict detection: if two sources disagree on a model ID, show both and mark
  the row "unverified".
- No images by default; they bloat the DB and add network fetches. Optional
  remote images with a cache.
- Do not hardcode vendor quirks. If a quirk is needed, make it an explicit,
  sourced rule (model ID → delay/MTU/bond preference) with a test.

Separate test tool, not a user-facing feature: a `fp-provider-sim` binary uses
`bluer`'s GATT server and advertiser to emulate a Fast Pair Provider. It is the
fixture for the simulator modes in section 6.3 and is never shipped as a way to
impersonate a real accessory. It can also be used to reproduce the paper's
test cases without touching consumer hardware.

### 5.7 GATT transport and protocol engine

Define a transport trait so the engine is testable without BlueZ:

```rust
#[async_trait::async_trait]
pub trait GattTransport: Send {
    async fn connect(&mut self) -> Result<(), TransportError>;
    async fn disconnect(&mut self) -> Result<(), TransportError>;
    async fn services(&mut self) -> Result<Vec<ServiceInfo>, TransportError>;
    async fn read(&mut self, uuid: Uuid) -> Result<Vec<u8>, TransportError>;
    async fn write(&mut self, uuid: Uuid, value: &[u8], kind: WriteKind)
        -> Result<(), TransportError>;
    async fn subscribe(&mut self, uuid: Uuid)
        -> Result<NotificationStream, TransportError>;
}
```

The `bluer` implementation resolves characteristics by UUID from
`Device::services()`, not by D-Bus object path. The mock implementation in tests
replays recorded or synthesized notifications.

Engine:

- `State` enum: `Idle`, `Connecting`, `Discovering`, `ReadingModel`,
  `ResolvingKey`, `Subscribing`, `SendingKbp`, `AwaitingKbp`, `Verifying`,
  `Bonding`, `AwaitingPasskey`, `Confirming`, `WritingAccountKey`, `Done`,
  `Failed`, `Cancelled`.
- `Event` enum: `Connected`, `ServicesResolved`, `ModelRead`, `KeyResolved`,
  `Subscribed`, `KbpWritten`, `KbpNotification(Vec<u8>)`, `BondState(bool)`,
  `AgentPasskey(u32)`, `PasskeyNotification(Vec<u8>)`, `AccountKeyWritten`,
  `Timeout(Stage)`, `Error(TransportError)`, `Cancel`.
- `Action` enum: `Connect`, `Discover`, `ReadModel`, `Subscribe`, `WriteKbp`,
  `WaitKbp`, `Pair`, `WritePasskey`, `Confirm`, `WriteAccountKey`, `Disconnect`,
  `EmitEvidence`, `Stop`.
- The driver executes actions and feeds events; the pure transition function is
  unit-tested with a table of (state, event) → (next state, actions).
- One `Deadline` per stage, not per callback; cancellation via
  `CancellationToken` and `select!`.
- Zeroize `K`, the account key and the passkey buffers on drop. No `Debug` on
  secret types.

### 5.8 Verification-only flow (default)

Preconditions: Fast Pair advertisement or GATT model ID; model public key in
the DB; user selected the device and accepted the verification probe scope.

Steps:

1. Connect LE; discover services; read `FE2C1233` if the advertisement did not
   provide a model ID.
2. Resolve the model public key. If missing, stop with `ModelKeyUnavailable`.
3. Generate ephemeral P-256 key; derive `K`.
4. Subscribe to `FE2C1234`; write the 80-byte initial request:
   `AES-128-ECB(K, 00 00 | provider_addr(6) | salt(8)) || PK_s(64)`.
   Use flags `0x00`; do not set bit 1 (provider-initiated bonding) in the
   default probe. The salt must be random and fresh; never reuse a salt.
5. Await a notification with a 10 s deadline. Decrypt it with `K`.
6. If the plaintext is type `0x01` with a valid provider BR/EDR address, or
   type `0x02` with a valid address count/address, record `Vulnerable` with
   evidence: model ID, request/response hex (redacted), decrypted address,
   timing, RSSI, adapter, BlueZ version.
7. If the write is rejected with an ATT error indicating authentication,
   authorization, encryption, or write-not-permitted, record `Patched`.
8. If the write succeeds but no notification arrives, record `Inconclusive`
   ("no response; consistent with patched firmware, a non-Fast Pair device, or
   a Provider that silently drops the request"). Do not call it vulnerable.
9. If the service/characteristic is missing, record `NotApplicable`.
10. Disconnect immediately. Do not bond. Do not write the account key.
11. If the device is currently in pairing mode (advertising a Model ID), flag
    the run as "pairing mode; the state-predicate test is not meaningful" and
    require the user to take it out of pairing mode for a valid test.
12. Rate-limit per device: one probe per explicit user action, no automatic
    retry loop. The spec counts failed probes; ten within five minutes can lock
    the Provider out of new pairing requests for five minutes.

This flow sends a valid pairing request and can transiently hold a pairing
session open for up to 10 s until the link disconnects. That is why it still
needs per-device consent, even though it does not bond or persist anything. The
report recommends labeling it "state-changing probe", not "passive check".

### 5.9 Lab chain (bond, passkey, account key)

Only after a `Vulnerable` verdict and a `LabSession` with `Bond` and
`AccountKeyWrite` scopes.

1. Keep the LE GATT link from the verification run. Do not reconnect; `K` is
   bound to the link.
2. Use flags `0x00` for the KBP request and let the Seeker initiate the bond;
   this matches the specification's default path and avoids the flag-numbering
   ambiguity. Only use a provider-initiated bonding flag after validating it on
   the simulator and a real device.
3. Register a scoped `Agent` for the target address. `request_confirmation`
   receives BlueZ's 6-digit passkey. `request_authorization` denies by default.
4. Call `Device1.Pair()` (or `Device::pair()`), which starts BR/EDR pairing.
5. On `RequestConfirmation(passkey)`:
   - Build the passkey block: `0x02 | passkey_be(3) | salt(12)`, encrypt
     with `K`, write to `FE2C1235` (the official harness uses 3 bytes for the
     passkey and 12 for the salt).
   - Await the Provider's type `0x03` passkey notification, decrypt and compare
     with the same passkey.
   - If equal, confirm; otherwise reject and abort.
6. After `Paired=true`, generate a random account key `0x04 | 15 random bytes`,
   encrypt with `K`, write to `FE2C1236`, and verify the write result. The spec
   discards `K` 10 s after the bond if the account-key write has not happened,
   so keep this step prompt-driven and bounded.
7. Zeroize `K` and the account key. Record only "account key write attempted /
   accepted / rejected"; never store the key or a hash of it.
8. Disconnect. Do not mark the device `Trusted`. If this run created the bond,
   offer "remove bond after test" as a separate, explicit cleanup action. If the
   device was already paired to the host, abort before pairing and warn: the
   test would disturb the owner's pairing.

Critical unknowns to spike:

- Can BlueZ keep the LE GATT link alive while BR/EDR pairing is in progress? If
  `Device1.Connect()` chooses one bearer, `Pair()` may drop LE. The official
  harness proves it is possible with `bluetoothctl` + D-Bus GATT; reproduce that
  before building the UI.
- Can the `bluer` agent callback safely write to the GATT characteristic while
  `Pair()` is pending, or does it deadlock on the same D-Bus connection? If it
  deadlocks, use a dedicated `bluetoothctl` PTY for pairing (the official
  harness approach) and keep the GATT writes in the app.
- Does `Device1.Pair()` use Numeric Comparison with the headset's IO
  capabilities? If it falls back to Just Works, the Fast Pair passkey exchange
  is moot and the chain should abort with a clear error.

### 5.10 HFP AG capture

The Linux host must be the HFP **Audio Gateway** to receive the headset
microphone. The headset is the Hands-Free unit. This is the opposite of the
"Linux as a Bluetooth headset" use case that most PipeWire documentation
covers, but PipeWire supports both roles (`hfp_ag` and `hfp_hf`).

Preferred path: PipeWire native HFP AG.

1. Confirm `bluez5.roles` includes `hfp_ag` (WirePlumber's default includes
   `hfp_ag`; the owner's stack is PipeWire 1.6.12 + WirePlumber 0.5.19).
2. Pair/bond the device (lab chain or normal Bluetooth settings).
3. Find the card: `pactl -f json list cards` → `bluez_card.<MAC>`.
4. Select the AG profile (names vary by version: `audio-gateway`,
   `headset-audio-gateway`, `handsfree-audio-gateway`). Use `pactl
   set-card-profile`.
5. Wait for a source `bluez_input.<MAC>.*` whose properties include
   `device.api=bluez5`, `api.bluez5.address=<MAC>`, and an HFP profile/codec.
6. Record with `pw-record --target <node> --rate 16000 --channels 1 --format
   s16 <file>.wav` (mSBC) or 8000 Hz (CVSD). Verify the first samples are not
   silence and the source address is the target.
7. On stop, finalize WAV, compute SHA-256, show the file; delete unless "Keep".

Fallback: BlueALSA with HFP AG.

- Run `bluealsa -p hfp-ag` (and `hsp-ag` if needed).
- Use `bluealsa-hfp-ag-plugin` (`hfpag:<MAC>` ALSA PCM) for headsets that
  require an active call before accepting SCO. The plugin sends the necessary
  HFP signalling and exposes `arecord -D hfpag:<MAC>`.
- BlueALSA's wiki describes its internal HFP-AG implementation as incomplete
  and non-compliant with the HFP specification, but sufficient for most
  hands-free units and headphones to transfer audio in both directions. It does
  not implement call management.

Last resort: minimal HFP AG in Rust.

- Register `org.bluez.Profile1` for HFP AG UUID `0000111F-...` (RFCOMM channel
  13 by default), handle the AT service-level connection (`AT+BRSF`, `AT+CIND`,
  `AT+CMER`, `AT+BCC`, `AT+BCS`), then open a SCO socket (`BTPROTO_SCO`) to the
  device and read PCM. This is a 2–4 week R&D item; socket permissions vary by
  distribution and may need an extra capability or group membership. Do not put
  it in the first milestone.

Whichever path is used:

- Never start capture unless the source is verified as the target device.
  Abort if the routed source is the laptop microphone.
- Show a persistent recording banner and a visible timer.
- Cap duration (e.g., 60 s) and size; auto-delete on stop unless the user
  explicitly keeps the file.
- Do not capture in the background or on app start.
- Never upload recordings; they stay in the local app data directory.
- Do not play the capture to speakers without a second, explicit "monitor"
  consent; warn that it may be audible to others.
- Record codec/profile diagnostics, not audio content, in the log.

### 5.11 UI

Port the Android visual language but change the semantics:

- **Scan page**: Fast Pair only by default; "All BLE" requires a privacy
  confirmation. Show adapter, BlueZ version, scan state, and a stop button.
- **Device list**: name, address (masked by default), RSSI, model ID, vendor,
  "pairing mode" vs "account data" badge, test status. Sort by RSSI.
- **Device detail**:
  - Overview: properties, first/last seen, address type, model metadata.
  - Advertisement: decoded fields, raw hex, timeline, RSSI graph.
  - GATT: service/characteristic tree, properties, read/write/notify.
  - Fast Pair: model key status, verification result, evidence, lab actions.
  - Audio: HFP state, profile, codec, source node, record/monitor controls.
- **Statuses**: `Not tested`, `Vulnerable`, `Patched`, `Inconclusive`,
  `Not applicable`, `Error`, `Cancelled`. Never a single "VULNERABLE" from a
  write ACK.
- **Lab mode**: a separate screen with a red banner, device ownership
  attestation, scope checkboxes, typed device name/address, a plain-language
  effect list, an expiry timer, and a "Stop and clean up" button.
- **Evidence**: a per-run timeline with decoded KBP request/response, model
  ID, adapter, BlueZ version, timings, and redacted addresses. Export
  JSON/Markdown; preview redaction before writing.
- **Localization**: upstream has `values/` (English) and `values-zh/`; the port
  should keep English source strings and add a pt-PT catalog, per the project
  language rule.

### 5.12 Logging and evidence

- `tracing` with a JSON layer; one correlation ID per run.
- SQLite `audit_log` for state-changing actions; append-only.
- Redaction by default:
  - MAC addresses masked (consistent with the existing `LogStore.mask`).
  - Device names optional; serial numbers never.
  - No account keys, passkeys, `K`, or audio in logs.
  - Raw KBP bytes may be logged in lab mode with the address redacted.
- Export preview: show exactly what will be written, with a "include full
  addresses" toggle that is off by default.
- Retention: 7 days for logs, 24 h for advertisements, manual for runs and
  recordings; a "purge all" action with confirmation.

### 5.13 Safety gates

Define a `ConsentScope` enum and a `LabSession` token:

```rust
enum ConsentScope {
    PassiveScan,
    GattRead,
    VerificationProbe,
    Bond,
    AccountKeyWrite,
    HfpConnect,
    HfpCapture,
    AudioPlayback,
}

struct LabSession {
    address: Address,
    scopes: BTreeSet<ConsentScope>,
    expires_at: Instant,
    consent_id: Uuid,
}
```

Rules enforced in code, not prose:

- `VerificationProbe` is required for `fp_verify`; it is per-device and
  time-limited (e.g., 10 minutes).
- `Bond` is required for `Device1.Pair`; `AccountKeyWrite` is required for a
  write to `FE2C1236`; `HfpCapture` is required for `pw-record`.
- The `GattTransport` write method rejects writes to `FE2C1236` unless the
  session has `AccountKeyWrite`; this is the single gateway, not a UI check.
- `Device1.Pair` is rejected if the device is already paired to the host
  (`AlreadyExists`) or if the session lacks `Bond`.
- The agent only confirms the target address; it denies all other devices.
- No flood API exists. If a research build adds repeated writes, it is a
  separate binary/feature with a hard cap and a `DestructiveRepeat` scope that
  is not exposed in normal builds.
- No Find Hub enrollment API exists. Read-only detection of FMDN service data is
  allowed; account binding for tracking is out of scope.
- HFP capture aborts if the source node's Bluetooth address does not match the
  target, or if no non-silent samples arrive within a short startup window.
- Recording files are created with `0600`, in the app data dir, and deleted on
  stop unless kept.
- The audit log records the consent ID for every state-changing action.

### 5.14 State chart

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> Connecting: verify
    Connecting --> Discovering: connected
    Discovering --> ReadingModel: services resolved
    ReadingModel --> ResolvingKey: model id
    ResolvingKey --> Subscribing: key found
    ResolvingKey --> Failed: key missing
    Subscribing --> SendingKbp: notifying
    SendingKbp --> AwaitingKbp: write ok
    SendingKbp --> Failed: write rejected
    AwaitingKbp --> Vulnerable: valid response
    AwaitingKbp --> Inconclusive: timeout
    Vulnerable --> Disconnecting: verification only
    Vulnerable --> Bonding: lab bond
    Bonding --> AwaitingPasskey: agent passkey
    AwaitingPasskey --> Confirming: passkey written
    Confirming --> WritingAccountKey: paired
    WritingAccountKey --> Done: write accepted
    WritingAccountKey --> Failed: write rejected
    Disconnecting --> Done
    Failed --> [*]
    Done --> [*]
    Cancelled --> [*]
```

The transition table should be a Rust match that is unit-tested; the Mermaid
diagram is documentation, not the source of truth. A test can parse the table
and assert every state is reachable and every terminal state is handled.
Cancellation is available from every non-terminal state; it is omitted from the
diagram for readability. If the agent/GATT re-entrancy or the LE/BR/EDR
coexistence proves racy, model the pairing session in TLA+ (or a small
exhaustive state-space test) before shipping.

---

## 6. Feasibility, effort, hardware and testing

### 6.1 Feasibility matrix

| Capability | Feasibility | Main risk | Effort |
|---|---|---|---|
| BLE scan, adv parsing, history, model ID DB | High | Parser edge cases; RPA/identity handling | 3–5 days |
| Generic GATT explorer | High | BlueZ object/property quirks; long reads/writes | 2–3 days |
| Model key acquisition (seed + manual import) | High | Legal/ToS if remote API is used; key coverage | 2–3 days |
| Verification-only (spec-compliant) | High | Needs a real model key and a test device; RPA address | 4–6 days |
| Bond + passkey (Numeric Comparison) | Medium | BlueZ agent/GATT re-entrancy; LE/BR/EDR coexistence | 5–8 days |
| Account-key write | Medium | `K` lifetime across the bond; destructive state | 2–3 days after bond |
| HFP AG capture | Medium-low | Headset quirks; SCO routing; PipeWire/BlueALSA differences | 5–10 days spike, plus fallback |
| Evidence/export/reporting | High | Redaction correctness | 2–3 days |
| Total M5a (scan/GATT/verify) | High | — | ~2 weeks |
| Total M5b (lab chain + HFP) | Medium | HFP may slip | ~2–4 weeks |

The roadmap's M5 estimate of 6–8 days for BLE/WhisperPair plus GeoMac is not
realistic for a spec-compliant, tested implementation. Split it:

- **M5a** (1.5–2 weeks): scanner, adv parser, model DB, GATT explorer,
  verification-only, simulator, UI, logging, safety gates.
- **M5b** (2–3 weeks): lab chain (bond/passkey/account key), HFP diagnostics,
  HFP capture spike/fallback, evidence export.

### 6.2 Hardware

The paper demonstrated the attack at up to roughly 14 m with commodity hardware.
Lab tests can be much closer; range depends on the adapter, antenna and
environment.

Minimum:

- A dual-mode Bluetooth adapter with BR/EDR + LE, simultaneous connections,
  SSP/Numeric Comparison, and SCO over HCI. The reference host has `hci0`
  (Realtek RTL8852BE, USB `0bda:b85c`); `btmgmt info` reports supported settings
  `br/edr le ssp secure-conn privacy wide-band-speech cis-central
  cis-peripheral`, so the radio is plausible for both BLE and mSBC HFP. Validate
  with a real device and `btmon`; do not assume.
- A dedicated test accessory that is known vulnerable and can be dedicated to
  testing. Many devices were patched after the January 2026 disclosure; old
  firmware or used units may be needed. Keep a patched device for negative
  tests.
- A second Linux host or a Raspberry Pi 4/5 with BlueZ for the Fast Pair
  provider simulator. The official harness was tested on a Pi 4 with BlueZ
  5.82; the owner has BlueZ 5.88 on Arch.
- Optional: a second Bluetooth adapter (`hci1`) on the same machine for the
  simulator; a BLE sniffer (nRF52840 + Wireshark) for advertisement/GATT
  validation; a second phone with nRF Connect for observing advertisements and
  normal pairing behavior.

Not useful:

- Android emulator: no real Bluetooth stack.
- QEMU without USB passthrough: no radio.
- A single adapter trying to be both seeker and provider: the radio cannot
  connect to itself; use a second adapter or a second host.

### 6.3 Test strategy

Wire the unit tests, simulator tests and safety guards into `scripts/test.sh`.
Real-hardware tests stay a separate, opt-in target because they need a radio and
a dedicated device. The default CI run must never touch a real accessory.

**Unit tests (CI, no radio):**

- Google cryptographic test vectors:
  - SHA-256 of `11 22 33 44 55 66`.
  - AES-128-ECB of the published block with the published key.
  - ECDH P-256 Bob/Alice keys → shared secret.
  - SHA-256(shared secret)[0..16] → AES key.
  - Bloom filter with the published salt and account keys → `02 0C 80 2A`,
    `84 4A 62 20 8B`, etc.
  - AES-CTR, HMAC-SHA256, Additional Data packet encode/decode.
- KBP build/parse:
  - Initial request with public key → 80 bytes, correct flags/address/salt.
  - Account-key request without public key → 16 bytes.
  - Response type `0x01` and `0x02` decode.
  - Passkey type `0x02`/`0x03` with a 3-byte big-endian passkey and 12-byte
    salt.
  - Account key `0x04`/`0xFF` plaintext format.
  - Reject wrong address, wrong key, truncated blocks, all-zero/all-FF.
- Advertisement parser:
  - 3-byte model ID including high-bit IDs (`0xF00000`).
  - Account data with filter + salt + battery.
  - Malformed/truncated TLVs → error, not panic.
  - Both legacy and current service data.
- Model DB:
  - Schema validation, duplicate IDs, invalid public keys, missing license.
  - Source conflict detection.
- State machine:
  - Table-driven (state, event) → (state, actions).
  - Every path terminates; cancellation at every await; no state leak.
- Safety:
  - `fp_verify` cannot write `FE2C1236` or call `Pair`.
  - `AccountKeyWrite` requires the scope; `HfpCapture` requires the scope.
  - Redaction of MACs in logs and exports.
- Property tests (proptest): arbitrary 0xFE2C payloads never panic; KBP
  round-trip; Bloom filter membership for random keys.

**Simulation (hardware or CI):**

Build a Fast Pair Provider simulator with `bluer`'s GATT server and advertiser:

- Advertise a configurable 3-byte model ID or account data.
- Expose `FE2C1233`/`FE2C1234`/`FE2C1235`/`FE2C1236`.
- Modes:
  - `vulnerable`: accept a public-key KBP request outside pairing mode,
    decrypt, respond.
  - `patched`: ignore the request outside pairing mode; return no notification.
  - `write-ack-only`: accept the ATT write, never notify (the Android app would
    call this vulnerable; the Linux app must call it inconclusive).
  - `no-model-id`: expose the service but not the Model ID characteristic.
  - `account-only`: advertise account data, require an account key.
  - `extended-response`: respond with type `0x02`.
  - `requires-bond`: accept KBP but require a bond for the account key.
  - `nonce-reuse`: accept repeated salts (for the nonce-reuse test).
- Run it on `hci1` or a second host; the app connects over the air.
- This is the main regression bed; it avoids touching real devices for every
  change and lets CI run a deterministic "vulnerable" and "patched" target.

**Hardware-in-the-loop:**

- Verification on a patched device: expect `Patched` or `Inconclusive`, never
  `Vulnerable`.
- Verification on a known vulnerable device: expect `Vulnerable` with a
  decrypted BR/EDR address; compare with the official harness output for the
  same model.
- Non-Fast Pair BLE device: `NotApplicable`.
- Device in pairing mode: flag "not meaningful"; take it out of pairing mode
  and rerun.
- Lab chain on a dedicated vulnerable device: bond, passkey, account key;
  capture `btmon`; confirm the account key write is accepted; verify the device
  is still usable by its owner afterward (or remove the bond).
- HFP: test a headset that accepts SCO outside a call and one that requires a
  call (BlueALSA hfp-ag plugin); verify the source address, non-silence, codec,
  profile switch, disconnect, and cancel. Confirm the laptop mic is never
  captured.

**Adversarial/negative:**

- Malformed advertisements (fuzz), truncated KBP, wrong model key, wrong
  provider address, replayed salt, invalid curve point (if implementing the
  invalid-curve test), GATT write ACK without notify, service missing,
  characteristic missing, connection drop at each stage, adapter reset.
- A patched device that returns an ATT error vs one that silently drops: both
  must be non-vulnerable verdicts, with different evidence.

**Metrics and UI proof:**

- Time to verdict; connection success rate; false-positive rate vs the official
  harness; HFP capture success rate by device/adapter; number of inconclusive
  results; crash/leak rate.
- Every UI change ends with a screenshot or accessibility snapshot of the real
  Tauri window on Omarchy, plus the Rust test that proves the state transition
  it displays.

---

## 7. Expansion opportunities beyond the Android version

| Opportunity | Description | Priority | Risk |
|---|---|---|---|
| BLE GATT explorer | Full service/characteristic tree, properties, read/write/notify, descriptors, hex/ASCII/JSON views, MTU | High | Low; generic write needs confirmation |
| Fast Pair model database | Sourced model IDs, names, vendors, types, features, public keys, licenses, update/import | High | Low; API ToS if remote |
| Account-key filter analysis | Test whether a user-supplied key matches the advertised Bloom filter; explain the result | Medium | Low; never store the key |
| Device fingerprinting | Model ID, vendor, firmware revision (`0x2A26`), battery, feature flags, UUID set, manufacturer data, address type, TX power | Medium | Medium; tracking if history is retained |
| Advertisement history | Timeline, RSSI graph, payload diffs, export JSON/PCAP, retention controls | Medium | Medium; MAC privacy |
| Find Hub / Find My Device research | Read-only detection of FMDN service data and account-data advertising; explain OAK semantics | Low | High; do not enroll or track |
| HFP capture (lab) | AG role, source verification, WAV recording, codec diagnostics, consent | Medium | High; privacy |
| Safe verification-only mode | Default probe with valid KBP, no bond, no account key, evidence-first verdicts | High | Medium; state-changing probe |
| Audio Switch / Message Stream | RFCOMM Message Stream, switch back to the original host; etiquette feature | Low | Medium; state-changing |
| LE Audio / Auracast detection | Parse Fast Pair LE Audio Sharing payload, capability map, broadcast discovery (read-only) | Low | Low |
| CVE pack integration | `content/cve-pack/CVE-2025-36911.json` with safe probe, evidence schema, references | High | Low |
| Evidence/reporting | JSON/Markdown bundle with redaction, adapter/BlueZ versions, decoded messages | High | Low |
| Provider simulator | Developer test tool for vulnerable/patched behaviors | High (internal) | Low |
| Multi-adapter doctor | Enumerate hciX, capabilities, SCO support, choose scan vs lab adapter | Medium | Low |

---

## 8. Destructive or privacy-invasive parts, and safe defaults

| Action | Effect | Risk | Default | Gate |
|---|---|---|---|---|
| Passive BLE scan | Collects nearby MACs, names, RSSI | Privacy; tracking if retained | Off until user presses Scan; Fast Pair only | Explicit scan action; 24 h retention; MAC masking |
| GATT connect/read | Visible connection; reads model/firmware | Low; device may log | On device selection | User selected device |
| Verification probe (KBP write) | Sends a valid initial pairing request; the pairing session may stay open for up to 10 s | State-changing; could interfere with the owner | Off; per-device | `VerificationProbe` scope; no bond; disconnect |
| Bond | Creates a BR/EDR bond; may steal/duplicate the owner's pairing | High; persistent state | Off | `Bond` scope; abort if already paired; cleanup offer |
| Account-key write | Stores attacker key; evicts owner keys; enables subsequent pairing/Find Hub binding | High; persistent, privacy-invasive | Off | `AccountKeyWrite` scope; single key; no storage; lab only |
| Flood account keys | Repeats account-key writes; evicts legitimate keys | Denial of service | Removed | No API in normal builds |
| HFP connect | Switches audio profile; may interrupt calls/music | Medium | Off | `HfpConnect` scope; warn |
| HFP capture | Records headset microphone | High privacy | Off | `HfpCapture` + record consent; source check; 60 s cap; auto-delete |
| Audio passthrough | Plays headset mic to speakers | High privacy/annoyance | Off | `AudioPlayback` scope; explicit; volume cap |
| Auto-confirm pairing | Bypasses user confirmation for any matching device | High security | Removed | Scoped agent only; compare passkey |
| Full-MAC logs/exports | Shares device identifiers | Privacy | Redacted | Opt-in; preview |
| Find Hub enrollment | Registers device to an account for tracking | High privacy | Not implemented | Read-only detection only |
| Remote model lookup | Sends model ID to Google | Privacy/ToS | Off | Setting; cache; no credentials in repo |

Safe defaults, in one list:

1. **Verification-only by default.** No bond, no account key, no audio.
2. **Per-device, per-scope consent.** No global "accept all"; the one-time
   disclaimer is not enough.
3. **No account-key exfiltration or persistence.** Generate in memory, write
   once, zeroize, never log/store/export.
4. **No flood, no Find Hub enrollment, no global auto-confirm.**
5. **No audio capture without an explicit record action and source
   verification.** Never capture the laptop mic while claiming the headset.
6. **Redacted logs/exports; short retention; purge controls.**
7. **Fail closed when the model key is missing.** No fake crypto, no write-ACK
   verdict.
8. **`Inconclusive` is a first-class result.** A patched device and a silent
   device look similar; say so.
9. **Abort if the device is already paired to the host**, unless the user
   explicitly chooses a lab override and understands the owner's pairing may be
   disturbed.
10. **No background scanning or capture.** Everything starts from a user
    action and stops on window close/cancel.
11. **No telemetry or cloud sync by default.** Logs, evidence and recordings
    stay local; remote model lookup is the only optional network call.

Legal/ethical note: intercepting communications and unauthorized access to
devices are criminal offences in many jurisdictions, even if the radio signal
is public. The app should state that it is for authorized testing on devices you
own or have written permission to test; that is not a substitute for legal
advice. The Android module's disclaimer is a starting point, but per-action
consent is the real control.

---

## 9. Open decisions

1. **BLE stack.** Recommend `bluer` and update ADR-004 ("likely `btleplug`")
   after a spike. Keep `GattTransport` so the choice is reversible.
2. **Model key source.** Seed DB + manual import is mandatory; remote gRPC
   lookup is optional and behind a setting. Do not ship credentials.
3. **HFP path.** Spike PipeWire native HFP AG first. If the target headset does
   not expose a source outside a call, use BlueALSA `hfp-ag` +
   `bluealsa-hfp-ag-plugin`. Only then consider a minimal Rust AG.
4. **Lab mode packaging.** Runtime gate vs compile-time feature. Recommend a
   runtime `LabSession` with a compile-time `lab` feature for release builds
   that want to omit the code entirely.
5. **Account-key write in released builds.** Recommend keeping it out of the
   default build and shipping it only in a research/lab build, because its only
   purpose is persistence and it is the most destructive primitive.
6. **Model DB licensing.** `model_ids.csv` and `device-info.json` are CC BY 4.0;
   include attribution and a license notice. Do not copy the paper text.
7. **`btmon` integration.** Optional; useful for evidence but requires root.
   Keep it behind the helper and out of the default path.

---

## 10. References

Repository paths (upstream `zalexdev/strykerapp` @ `7590566`):

- `app/src/main/java/com/zalexdev/stryker/wpair/FastPairExploit.java`
- `app/src/main/java/com/zalexdev/stryker/wpair/VulnerabilityTester.java`
- `app/src/main/java/com/zalexdev/stryker/wpair/WpairScanner.java`
- `app/src/main/java/com/zalexdev/stryker/wpair/FastPairDevice.java`
- `app/src/main/java/com/zalexdev/stryker/wpair/BluetoothAudioManager.java`
- `app/src/main/java/com/zalexdev/stryker/wpair/WpairFragment.java`
- `app/src/main/java/com/zalexdev/stryker/wpair/WpairDeviceDialog.java`
- `app/src/main/java/com/zalexdev/stryker/wpair/WpairDeviceAdapter.java`
- `app/src/main/java/com/zalexdev/stryker/wpair/WpairLog.java`
- `app/src/main/java/com/zalexdev/stryker/wpair/WpairTerminal.java`
- `app/src/main/java/com/zalexdev/stryker/wpair/WpairRecordingsFragment.java`
- `app/src/main/res/layout/fragment_wpair_main.xml`
- `app/src/main/res/layout/dialog_wpair_device_actions.xml`
- `app/src/main/res/values/strings.xml` (lines 976–1031)
- `app/src/main/AndroidManifest.xml` (lines 26–37)
- `app/src/main/java/com/zalexdev/stryker/MainActivity.java` (lines 858, 906)
- `app/src/main/java/com/zalexdev/stryker/dashboard/Dashboard.java` (line 931)
- `README.md` (line 25)

Protocol and research:

- Google Fast Pair, characteristics:
  <https://developers.google.com/nearby/fast-pair/specifications/characteristics>
- Google Fast Pair, GATT procedure:
  <https://developers.google.com/nearby/fast-pair/specifications/service/gatt>
- Google Fast Pair, Provider advertising:
  <https://developers.google.com/nearby/fast-pair/specifications/service/provider>
- Google Fast Pair, configuration and anti-spoofing:
  <https://developers.google.com/nearby/fast-pair/specifications/configuration>
- Google Fast Pair, BLE device specification:
  <https://developers.google.com/nearby/fast-pair/specifications/bledevice>
- Google Fast Pair, cryptographic test cases:
  <https://developers.google.com/nearby/fast-pair/specifications/appendix/cryptotestcases>
- Google Fast Pair FAQ (model keys are only visible to registered projects):
  <https://developers.google.com/nearby/fast-pair/fast-pair-faq>
- WhisperPair paper, "One Tap to Hijack Them All: A Security Analysis of the
  Google Fast Pair Protocol", IEEE S&P 2026:
  <https://whisperpair.eu/whisperpair.pdf>
  DOI: <https://doi.org/10.1109/SP63933.2026.00210>
- CVE-2025-36911 record:
  <https://cveawg.mitre.org/api/cve/CVE-2025-36911>
- Google Pixel security bulletin referenced by the CVE:
  <https://source.android.com/docs/security/bulletin/pixel/2026/2026-01-01>
- Official reference implementation and Linux harness:
  <https://github.com/KULeuven-COSIC/WhisperPair>
- Harness protocol code:
  <https://github.com/KULeuven-COSIC/WhisperPair/blob/main/toolkit-server/src/protocol.ts>
- Harness Fast Pair service code:
  <https://github.com/KULeuven-COSIC/WhisperPair/blob/main/toolkit-server/src/fast-pair-service.ts>
- Model ID list (2,878 lines including the header, CC BY 4.0):
  <https://github.com/KULeuven-COSIC/WhisperPair/blob/main/model_ids.csv>
- Cached model metadata for the 25 tested devices (CC BY 4.0):
  <https://github.com/KULeuven-COSIC/WhisperPair/blob/main/toolkit-server/device-info.json>

Linux/BlueZ:

- BlueZ D-Bus GATT API:
  <https://bluez.readthedocs.io/en/latest/gatt-api/>
- BlueZ D-Bus Device API:
  <https://bluez.readthedocs.io/en/latest/device-api/>
- BlueZ D-Bus Agent API:
  <https://bluez.readthedocs.io/en/latest/agent-api/>
- BlueZ Profile API:
  <https://bluez.readthedocs.io/en/latest/profile-api/>
- `bluer` crate:
  <https://docs.rs/bluer/latest/bluer/>
- `btleplug` crate:
  <https://docs.rs/btleplug/latest/btleplug/>
- PipeWire/WirePlumber Bluetooth configuration:
  <https://pipewire.pages.freedesktop.org/wireplumber/daemon/configuration/bluetooth.html>
- Arch Wiki, Bluetooth headset:
  <https://wiki.archlinux.org/title/Bluetooth_headset>
- BlueALSA HFP/HSP:
  <https://github.com/arkq/bluez-alsa/wiki/Using-BlueALSA-with-HFP-and-HSP-Devices>
- BlueALSA HFP AG helper plugin:
  <https://github.com/borine/bluealsa-hfp-ag-plugin>

Android reference:

- `BluetoothGatt`:
  <https://developer.android.com/reference/android/bluetooth/BluetoothGatt>
- `BluetoothLeScanner`:
  <https://developer.android.com/reference/android/bluetooth/le/BluetoothLeScanner>
- `BluetoothHeadset`:
  <https://developer.android.com/reference/android/bluetooth/BluetoothHeadset>
- `AudioRecord`:
  <https://developer.android.com/reference/android/media/AudioRecord>
- `MODIFY_PHONE_STATE`:
  <https://developer.android.com/reference/android/Manifest.permission#MODIFY_PHONE_STATE>
