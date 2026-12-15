# WiFi lab fixture

`crucible-lab-handshake.cap` is a synthetic WPA2-PSK 4-way handshake captured in
a local `mac80211_hwsim` lab namespace (AP SSID `Crucible-Lab`, passphrase
`cruciblelabpass`, BSSID `d6:8e:9a:96:2b:93`, client
`ca:91:b2:f0:01:47`). It contains only simulated radios; no production network,
host MAC or personal data. The lab client was deauthenticated with
`aireplay-ng --deauth 3` while `airodump-ng` captured on channel 6.

SHA-256: `45d2fcb9b50d39723a427d8b4084dfc1b896588e64dd3d8a1143b102a96eabe2`.

`lab_capture_verifies_and_cracks_with_a_known_wordlist` imports it, verifies it
with `aircrack-ng -j`, cracks it with a generated wordlist containing
`cruciblelabpass`, and skips when aircrack-ng is not installed.
