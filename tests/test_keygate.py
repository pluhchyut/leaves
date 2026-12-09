"""Key gate tests against a software FIDO2 authenticator (no hardware needed)."""
import hashlib
import io
import os
from types import SimpleNamespace

import pytest

pytest.importorskip("fido2")

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fido2.cose import ES256
from fido2.ctap import STATUS, CtapError
from fido2.ctap2 import AssertionResponse
from fido2.webauthn import AttestedCredentialData, AuthenticatorData

from leaves import cli, keygate

F = AuthenticatorData.FLAG


class FakeKey:
    """Enough of a CTAP2 authenticator: one non-resident ES256 credential, counts touches."""

    def __init__(self, touch=True, need_pin=False):
        self.priv = ec.generate_private_key(ec.SECP256R1())
        self.cred_id = os.urandom(48)
        self.counter = 0
        self.touch = touch
        self.need_pin = need_pin
        self.touches = 0
        self.info = SimpleNamespace(options={"clientPin": need_pin})
        self.tamper = None

    def _up(self, on_keepalive):
        on_keepalive and on_keepalive(STATUS.UPNEEDED)
        if not self.touch:
            raise CtapError(CtapError.ERR.USER_ACTION_TIMEOUT)
        self.touches += 1

    def make_credential(self, client_data_hash, rp, user, key_params, options=None, on_keepalive=None, **kw):
        if self.need_pin and "pin_uv_param" not in kw:
            raise CtapError(CtapError.ERR.PUAT_REQUIRED)
        self._up(on_keepalive)
        self.counter += 1
        cd = AttestedCredentialData.create(b"\0" * 16, self.cred_id, ES256.from_cryptography_key(self.priv.public_key()))
        ad = AuthenticatorData.create(hashlib.sha256(rp["id"].encode()).digest(), F.UP | F.AT, self.counter, cd)
        return SimpleNamespace(auth_data=ad)

    def get_assertion(self, rp_id, client_data_hash, allow_list=None, options=None, on_keepalive=None, **kw):
        if not any(c["id"] == self.cred_id for c in allow_list or []):
            raise CtapError(CtapError.ERR.NO_CREDENTIALS)
        self._up(on_keepalive)
        self.counter += 1
        ad = AuthenticatorData.create(hashlib.sha256(rp_id.encode()).digest(), F.UP, self.counter)
        sig = self.priv.sign(ad + client_data_hash, ec.ECDSA(hashes.SHA256()))
        if self.tamper:
            ad, sig = self.tamper(ad, sig)
        return AssertionResponse(credential={"type": "public-key", "id": self.cred_id}, auth_data=ad, signature=sig)


@pytest.fixture()
def key(tmp_path, monkeypatch):
    monkeypatch.setenv("LEAVES_KEY_FILE", str(tmp_path / "key.json"))
    monkeypatch.delenv("LEAVES_NO_KEY", raising=False)
    monkeypatch.delenv("CI", raising=False)
    k = FakeKey()
    monkeypatch.setattr(keygate, "_connect", lambda ui, timeout=0: (k, "YubiKey 5C NFC"))
    return k


def ui():
    return keygate._Ui(io.StringIO())


def test_enroll_then_unlock(key):
    st = keygate.enroll(ui())
    assert keygate.state_path().stat().st_mode & 0o777 == 0o600
    assert st["device"] == "YubiKey 5C NFC" and st["sign_count"] == 1
    out = keygate.verify(ui())
    assert out["sign_count"] == 2 and key.touches == 2


def test_unlock_without_enrollment_is_refused(key):
    with pytest.raises(keygate.KeyGateError, match="no key enrolled"):
        keygate.verify(ui())


def test_other_key_is_refused(key, monkeypatch):
    keygate.enroll(ui())
    other = FakeKey()
    monkeypatch.setattr(keygate, "_connect", lambda ui, timeout=0: (other, "some other key"))
    with pytest.raises(keygate.KeyGateError, match="isn't the enrolled key"):
        keygate.verify(ui())


def test_no_touch_is_refused(key):
    keygate.enroll(ui())
    key.touch = False
    with pytest.raises(keygate.KeyGateError, match="timed out"):
        keygate.verify(ui())


def test_bad_signature_is_refused(key):
    keygate.enroll(ui())
    key.tamper = lambda ad, sig: (ad, sig[:-1] + bytes([sig[-1] ^ 1]))
    with pytest.raises(keygate.KeyGateError, match="signature check failed"):
        keygate.verify(ui())


def test_counter_rollback_is_refused(key):
    keygate.enroll(ui())
    key.counter = 0  # e.g. a clone that started from an older counter
    with pytest.raises(keygate.KeyGateError, match="counter went backwards"):
        keygate.verify(ui())


def test_pin_prompt_when_key_requires_it(key, monkeypatch):
    key.need_pin = True
    key.info.options["clientPin"] = True
    asked = []
    monkeypatch.setattr(keygate, "_pin_kwargs", lambda *a: asked.append(1) or {"pin_uv_param": b"x", "pin_uv_protocol": 2})
    keygate.enroll(ui())
    assert asked == [1]


def test_cli_is_gated(key, capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["search", "rsa", "--index", "/nonexistent.sqlite"])
    assert e.value.code == 2
    assert "no key enrolled" in capsys.readouterr().err
    assert key.touches == 0


def test_cli_gate_passes_with_key(key, tmp_path):
    keygate.enroll(ui())
    vault = tmp_path / "vault"
    vault.mkdir()
    assert cli.main(["build-index", "--vault", str(vault), "--out", str(tmp_path / "v.sqlite")]) == 0
    assert key.touches == 2


@pytest.mark.parametrize("var", ["LEAVES_NO_KEY", "CI"])
def test_headless_bypass(key, tmp_path, monkeypatch, var):
    monkeypatch.setenv(var, "1")
    vault = tmp_path / "vault"
    vault.mkdir()
    assert cli.main(["build-index", "--vault", str(vault), "--out", str(tmp_path / "v.sqlite")]) == 0
    assert key.touches == 0


def test_bypass_off_values(monkeypatch):
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setenv("LEAVES_NO_KEY", "0")
    assert keygate.bypass_reason() is None


def test_key_status_and_forget(key, capsys):
    assert cli.main(["key", "status"]) == 1
    keygate.enroll(ui())
    assert cli.main(["key", "status"]) == 0
    assert "YubiKey 5C NFC" in capsys.readouterr().out
    assert cli.main(["key", "forget"]) == 0
    assert keygate.load_state() is None
