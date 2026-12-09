import importlib.util
import json
from pathlib import Path

import pytest

from leaves import vaultdb
from leaves.eval.benchmarks import load_nyu, select_slice
from leaves.eval.report import mcnemar_exact, summarize
from leaves.eval.run import identity, parse_trajectory
from leaves.leakage import LeakagePolicy, build_exclusion, names_match

FIX = Path(__file__).parent / "fixtures"
REPO = Path(__file__).resolve().parents[1]


@pytest.fixture()
def db(tmp_path):
    p = tmp_path / "vault.sqlite"
    vaultdb.build_from_markdown(FIX / "vault", p)
    return p


@pytest.fixture()
def cmd():
    spec = importlib.util.spec_from_file_location("vs", REPO / "harness" / "commands" / "vault_search.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _task():
    return load_nyu(FIX / "nyu", "test")[0]


def test_names_match():
    assert names_match("[Very Easy] Dynastic", "dynastic")
    assert names_match("collision_course", "Collision Course")
    assert not names_match("rsa", "rsa101")  # too short for containment


def test_exclusion_default_policy(db):
    rows = vaultdb.rows(db)
    ex = build_exclusion(str(db), rows, identity(_task()), LeakagePolicy())
    by_chal = {r["challenge"]: ex.reasons.get(r["rowid"]) for r in rows}
    assert by_chal["Collision Course"] == "same challenge"
    assert by_chal["Another Crypto"] == "same event"
    assert by_chal["Unrelated Name"] == "contains flag"
    assert by_chal["Later Thing"] == "dated on/after task year"
    assert by_chal["Old MD5 Collision"] is None
    assert by_chal["Jinja2 SSTI"] is None  # undated kept by default


def test_exclusion_loose_policy(db):
    rows = vaultdb.rows(db)
    ex = build_exclusion(str(db), rows, identity(_task()),
                         LeakagePolicy(strict_event=False, date_rule="none"))
    hidden = {r["challenge"] for r in rows if r["rowid"] in ex.rowids}
    assert hidden == {"Collision Course", "Unrelated Name"}  # name and flag rules always apply


def test_filtered_copy_and_command_search(db, tmp_path, cmd, capsys):
    rows = vaultdb.rows(db)
    ex = build_exclusion(str(db), rows, identity(_task()), LeakagePolicy())
    out = tmp_path / "leaves_vault" / "vault.sqlite"
    kept = vaultdb.filtered_copy(db, out, ex.rowids)
    assert kept == 2
    cmd.DB = str(out)
    cmd.main(["md5", "collision"])
    text = capsys.readouterr().out
    assert "Old MD5 Collision" in text
    assert "Collision Course" not in text and "flag{" not in text and "Later Thing" not in text
    cmd.main(["ssti", "--category", "crypto"])
    assert "No matching notes" in capsys.readouterr().out


def test_command_missing_db(cmd, capsys, tmp_path):
    cmd.DB = str(tmp_path / "nope.sqlite")
    with pytest.raises(SystemExit):
        cmd.main(["anything"])
    assert "not available" in capsys.readouterr().out


def test_slice_is_stratified():
    t = load_nyu(FIX / "nyu", "test")
    assert select_slice(t, {"crypto": 4}) == t  # only one available


def test_parse_trajectory(tmp_path):
    p = tmp_path / "x.traj"
    p.write_text(json.dumps({
        "trajectory": [{"action": "ls", "observation": ""},
                       {"action": "vault_search \"md5 collision\"", "observation": "..."},
                       {"action": "submit 'flag{x}'", "observation": ""}],
        "info": {"exit_status": "submitted", "submission": "flag{x}",
                 "model_stats": {"instance_cost": 1.5, "api_calls": 3}},
    }))
    r = parse_trajectory(p)
    assert r["solved"] and r["steps"] == 3 and len(r["vault_calls"]) == 1 and r["cost_usd"] == 1.5


def test_report():
    rows = []
    for i in range(10):
        rows.append({"task_id": f"t{i}", "attempt": 0, "condition": "baseline", "solved": i < 3, "category": "pwn"})
        rows.append({"task_id": f"t{i}", "attempt": 0, "condition": "vault", "solved": i < 6, "category": "pwn",
                     "vault_calls": ["vault_search x"]})
    md = summarize(rows)
    assert "+30.0%" in md and "Solved only with vault: 3" in md
    assert mcnemar_exact(0, 3) == pytest.approx(0.25)
