"""Hardware key gate: `leaves` won't run until you tap your security key.

Uses FIDO2 (CTAP2) straight over USB HID, so it works with any YubiKey 5 or
other FIDO2 key, on macOS without root, and without programming an OTP slot.

  leaves key enroll   register the key (one touch, PIN only if the key demands it)
  leaves key test     do the unlock ritual without running anything
  leaves key status   show what's enrolled
  leaves key forget   delete the enrollment (the gate then refuses to run)

Every other `leaves` command signs a fresh random challenge with the enrolled
credential and checks the signature against the stored public key, the
user-presence flag, the RP id hash and the signature counter. A replayed
response or a different key fails.

Headless runs skip the gate when LEAVES_NO_KEY=1 or CI is set. The agent
container never goes through this file: it calls harness/commands/vault_search.py.
"""
from __future__ import annotations

import base64
import getpass
import hashlib
import json
import os
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

RP_ID = "leaves.local"  # CTAP2 talks to the key directly, so no browser origin check applies
INSERT_TIMEOUT = 30.0


class KeyGateError(Exception):
    pass


def state_path() -> Path:
    return Path(os.environ.get("LEAVES_KEY_FILE", "~/.config/leaves/key.json")).expanduser()


def _truthy(v: str | None) -> bool:
    return bool(v) and v.strip().lower() not in ("0", "false", "no", "off")


def bypass_reason() -> str | None:
    if _truthy(os.environ.get("LEAVES_NO_KEY")):
        return "LEAVES_NO_KEY"
    if _truthy(os.environ.get("CI")):
        return "CI"
    return None


def load_state() -> dict | None:
    p = state_path()
    if not p.exists():
        return None
    return json.loads(p.read_text())


def _save_state(state: dict) -> None:
    p = state_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2) + "\n")
    os.chmod(tmp, 0o600)
    tmp.replace(p)


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


# --------------------------------------------------------------------------- UI


class _Ui:
    """The ceremony. Animated on a colour terminal, plain lines otherwise."""

    FRAMES = ["◜", "◠", "◝", "◞", "◡", "◟"]

    def __init__(self, stream=None):
        self.out = stream or sys.stderr
        self.fancy = self.out.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"
        self._msg = None
        self._stop = threading.Event()
        self._thread = None
        self._touch_shown = False

    def _c(self, code: str, s: str) -> str:
        return f"\033[{code}m{s}\033[0m" if self.fancy else s

    def banner(self, title: str) -> None:
        if self.fancy:
            self.out.write(self._c("2", "┌─ ") + self._c("1;32", "LEAVES") + self._c("2", f" · {title}\n"))
        self.out.flush()

    def wait(self, msg: str) -> None:
        """Show a waiting line; animated if we can."""
        self._end_spin()
        self._msg = msg
        if not self.fancy:
            self.out.write(msg + "\n")
            self.out.flush()
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._spin, daemon=True)
        self._thread.start()

    def _spin(self) -> None:
        i = 0
        while not self._stop.is_set():
            f = self.FRAMES[i % len(self.FRAMES)]
            self.out.write(f"\r\033[2K{self._c('2', '│')} {self._c('1;33', f)} {self._msg}")
            self.out.flush()
            i += 1
            self._stop.wait(0.09)

    def _end_spin(self) -> None:
        if self._thread:
            self._stop.set()
            self._thread.join()
            self._thread = None
            self.out.write("\r\033[2K")

    def keepalive(self, status: int) -> None:
        from fido2.ctap import STATUS

        if status == STATUS.UPNEEDED and not self._touch_shown:
            self._touch_shown = True
            self.wait("touch your key  " + self._c("2", "(it's blinking)"))

    def ok(self, msg: str) -> None:
        self._end_spin()
        prefix = self._c("2", "└─") + " " if self.fancy else ""
        self.out.write(f"{prefix}{self._c('1;32', '✓')} {msg}\n")
        self.out.flush()

    def fail(self, msg: str) -> None:
        self._end_spin()
        prefix = self._c("2", "└─") + " " if self.fancy else ""
        self.out.write(f"{prefix}{self._c('1;31', '✗')} {msg}\n")
        self.out.flush()

    def info(self, msg: str) -> None:
        self._end_spin()
        self.out.write(f"{self._c('2', '│')} {msg}\n" if self.fancy else msg + "\n")
        self.out.flush()


# ------------------------------------------------------------------- the device


def _list_devices():
    try:
        from fido2.hid import CtapHidDevice
    except ImportError as e:
        raise KeyGateError("the key gate needs python-fido2: pip install 'leaves[key]'") from e
    return list(CtapHidDevice.list_devices())


def _connect(ui: _Ui, timeout: float = INSERT_TIMEOUT):
    """Return (Ctap2, product name), waiting for the key to be plugged in."""
    from fido2.ctap2 import Ctap2

    devs = _list_devices()
    if not devs:
        ui.wait("insert your security key")
        deadline = time.monotonic() + timeout
        while not devs:
            if time.monotonic() > deadline:
                raise KeyGateError("no security key found")
            time.sleep(0.4)
            devs = _list_devices()
    dev = devs[0]
    try:
        ctap = Ctap2(dev)
    except Exception as e:  # U2F-only keys have no CTAP2
        raise KeyGateError(f"{dev.product_name or 'that key'} doesn't speak FIDO2 (CTAP2)") from e
    return ctap, (dev.product_name or "security key")


def _pin_kwargs(ctap, ui: _Ui, permission, client_data_hash: bytes) -> dict:
    from fido2.ctap2 import ClientPin

    if not ctap.info.options.get("clientPin"):
        raise KeyGateError("the key wants user verification but has no PIN set (set one with `ykman fido access change-pin`)")
    ui._end_spin()
    ask = getattr(ui, "ask_pin", None)  # the terminal UI supplies its own prompt
    pin = ask() if ask else getpass.getpass("│ FIDO2 PIN: " if ui.fancy else "FIDO2 PIN: ")
    cp = ClientPin(ctap)
    token = cp.get_pin_token(pin, permission, RP_ID)
    return {"pin_uv_param": cp.protocol.authenticate(token, client_data_hash), "pin_uv_protocol": cp.protocol.VERSION}


def _ctap_error(e, what: str) -> KeyGateError:
    from fido2.ctap import CtapError

    code = getattr(e, "code", None)
    msgs = {
        CtapError.ERR.NO_CREDENTIALS: "that isn't the enrolled key",
        CtapError.ERR.USER_ACTION_TIMEOUT: "no touch, timed out",
        CtapError.ERR.OPERATION_DENIED: "touch was denied",
        CtapError.ERR.KEEPALIVE_CANCEL: "cancelled",
        CtapError.ERR.PIN_INVALID: "wrong PIN",
        CtapError.ERR.PIN_BLOCKED: "PIN blocked, reset the key's FIDO app",
        CtapError.ERR.PIN_AUTH_BLOCKED: "too many wrong PINs, unplug and replug the key",
    }
    return KeyGateError(msgs.get(code, f"{what} failed: {e}"))


# --------------------------------------------------------------------- actions


def enroll(ui: _Ui | None = None) -> dict:
    from fido2 import cbor
    from fido2.ctap import CtapError
    from fido2.ctap2 import ClientPin

    ui = ui or _Ui()
    ui.banner("key enrollment")
    ctap, name = _connect(ui)
    ui.info(f"found {name}")
    cdh = hashlib.sha256(b"leaves/enroll/" + os.urandom(32)).digest()
    args = dict(
        client_data_hash=cdh,
        rp={"id": RP_ID, "name": "Leaves"},
        user={"id": os.urandom(16), "name": getpass.getuser(), "displayName": "Leaves vault"},
        key_params=[{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -8}],  # ES256, EdDSA
        options={"rk": False},
        on_keepalive=ui.keepalive,
    )
    try:
        try:
            att = ctap.make_credential(**args)
        except CtapError as e:
            if e.code != CtapError.ERR.PUAT_REQUIRED:
                raise
            att = ctap.make_credential(**args, **_pin_kwargs(ctap, ui, ClientPin.PERMISSION.MAKE_CREDENTIAL, cdh))
    except CtapError as e:
        raise _ctap_error(e, "enrollment") from e
    ad = att.auth_data
    cd = ad.credential_data
    if not ad.is_user_present() or cd is None:
        raise KeyGateError("the key didn't confirm a touch")
    state = {
        "version": 1,
        "rp_id": RP_ID,
        "device": name,
        "aaguid": bytes(cd.aaguid).hex(),
        "credential_id": _b64(cd.credential_id),
        "public_key": _b64(cbor.encode(dict(cd.public_key))),
        "sign_count": ad.counter,
        "enrolled_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    _save_state(state)
    ui.ok(f"{name} enrolled · fingerprint {fingerprint(state)}")
    return state


def fingerprint(state: dict) -> str:
    h = hashlib.sha256(_unb64(state["public_key"])).hexdigest()[:16]
    return ":".join(h[i : i + 4] for i in range(0, 16, 4))


def verify(ui: _Ui | None = None) -> dict:
    """Challenge the enrolled key. Returns the updated state or raises KeyGateError."""
    from cryptography.exceptions import InvalidSignature
    from fido2 import cbor
    from fido2.cose import CoseKey
    from fido2.ctap import CtapError
    from fido2.ctap2 import ClientPin

    ui = ui or _Ui()
    state = load_state()
    if state is None:
        raise KeyGateError("no key enrolled. Run `leaves key enroll` (or set LEAVES_NO_KEY=1)")
    ui.banner("hardware key required")
    ctap, name = _connect(ui)
    nonce = os.urandom(32)
    cdh = hashlib.sha256(b"leaves/unlock/" + nonce).digest()
    args = dict(
        rp_id=state["rp_id"],
        client_data_hash=cdh,
        allow_list=[{"type": "public-key", "id": _unb64(state["credential_id"])}],
        options={"up": True},
        on_keepalive=ui.keepalive,
    )
    try:
        try:
            resp = ctap.get_assertion(**args)
        except CtapError as e:
            if e.code != CtapError.ERR.PUAT_REQUIRED:
                raise
            resp = ctap.get_assertion(**args, **_pin_kwargs(ctap, ui, ClientPin.PERMISSION.GET_ASSERTION, cdh))
    except CtapError as e:
        raise _ctap_error(e, "unlock") from e

    pk = CoseKey.parse(cbor.decode(_unb64(state["public_key"])))
    try:
        resp.verify(cdh, pk)
    except InvalidSignature as e:
        raise KeyGateError("signature check failed") from e
    ad = resp.auth_data
    if ad.rp_id_hash != hashlib.sha256(state["rp_id"].encode()).digest():
        raise KeyGateError("assertion is for a different RP id")
    if not ad.is_user_present():
        raise KeyGateError("the key didn't confirm a touch")
    prev = state.get("sign_count", 0)
    if ad.counter and ad.counter <= prev:
        raise KeyGateError(f"signature counter went backwards ({ad.counter} <= {prev}); possible cloned key")
    state["sign_count"] = ad.counter
    state["last_unlock"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    _save_state(state)
    ui.ok(f"verified {name} · {fingerprint(state)} · vault unlocked")
    return state


def require() -> None:
    """Gate a command. Exits with status 2 if the key doesn't check out."""
    if bypass_reason():
        return
    ui = _Ui()
    try:
        verify(ui)
    except KeyboardInterrupt:
        ui.fail("cancelled")
        raise SystemExit(130)
    except KeyGateError as e:
        ui.fail(str(e))
        raise SystemExit(2)


def cli(action: str) -> int:
    ui = _Ui()
    try:
        if action == "enroll":
            if load_state() and input("a key is already enrolled. replace it? [y/N] ").strip().lower() != "y":
                return 1
            enroll(ui)
        elif action == "test":
            verify(ui)
        elif action == "status":
            st = load_state()
            if st is None:
                print("no key enrolled")
                return 1
            print(f"device       {st['device']}\nfingerprint  {fingerprint(st)}\nenrolled     {st['enrolled_at']}")
            print(f"last unlock  {st.get('last_unlock', 'never')}\nsign count   {st.get('sign_count', 0)}\nstate file   {state_path()}")
            if bypass_reason():
                print(f"gate         bypassed ({bypass_reason()} is set)")
        elif action == "forget":
            p = state_path()
            if p.exists():
                p.unlink()
                print(f"removed {p}")
    except KeyboardInterrupt:
        ui.fail("cancelled")
        return 130
    except KeyGateError as e:
        ui.fail(str(e))
        return 2
    return 0
