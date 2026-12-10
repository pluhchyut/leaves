# Hardware key gate

`leaves` refuses to run until you tap the security key you enrolled. It talks FIDO2 (CTAP2)
to the key over USB, so any YubiKey 5 works on macOS with no root and no slot programming.

```sh
pip install -e '.[key]'
leaves key enroll        # one touch; asks for the FIDO2 PIN only if your key insists
leaves search "tcache"   # ┌─ LEAVES · hardware key required
                         # │ ◜ touch your key  (it's blinking)
                         # └─ ✓ verified YubiKey 5C NFC · 664e:f0e9:1426:2619 · vault unlocked
leaves key status        # device, fingerprint, last unlock, signature counter
leaves key forget        # drop the enrollment
```

Each run signs a fresh random challenge with a non-resident ES256/EdDSA credential bound to
RP id `leaves.local`. The CLI checks the signature against the public key saved at enrollment,
the user-presence flag, the RP id hash, and that the signature counter went up. A different
key, a missed touch, a replayed or tampered response, or a cloned key with an old counter all
exit with status 2.

The enrollment lives in `~/.config/leaves/key.json` (mode 600; override with `LEAVES_KEY_FILE`).
It holds only the credential id and public key, never a secret.

## Headless runs

`LEAVES_NO_KEY=1` or `CI=true` skips the gate, so tests, CI and unattended eval runs keep working.
The agent's `vault_search` inside the SWE-agent container calls
`harness/commands/vault_search.py` directly and never touches the gate.

This is a ceremony, not encryption: the vault and index on disk are still plain files.
