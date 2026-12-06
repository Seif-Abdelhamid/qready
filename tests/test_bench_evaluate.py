"""bench/evaluate.py: metric arithmetic and the stale-label guard (no network)."""

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bench"))
_spec = importlib.util.spec_from_file_location("bench_evaluate", ROOT / "bench" / "evaluate.py")
ev = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ev)


def _label(hits, audit=None):
    a = {"miss": [], "indirect": [], "wrapper": [], "generic": [], "out": 0} | (audit or {})
    return {"project": "demo", "set": "held-out-2", "hits": hits, "audit": a}


def _tree(tmp_path):
    (tmp_path / "app.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "t.py").write_text("import hashlib\nhashlib.sha1(b'x')\n")
    return tmp_path


def test_evaluate_counts_labels_and_ignores_test_paths(tmp_path):
    label = _label(
        [{"loc": "app.py:2", "algo": "MD5", "label": "tp"}],
        {"miss": [{"loc": "app.py:9", "text": "x", "note": ""}], "generic": [{"loc": "a", "text": "b", "note": ""}]},
    )
    row = ev.evaluate(label, _tree(tmp_path), "python")
    assert (row["hits"], row["tp"], row["miss"], row["generic"]) == (1, 1, 1, 1)


def test_stale_labels_fail_loudly(tmp_path):
    with pytest.raises(SystemExit, match="labels are stale"):
        ev.evaluate(_label([]), _tree(tmp_path), "python")


def test_summary_math():
    rows = [
        {"hits": 10, "tp": 8, "mislabeled": 1, "fp": 1, "miss": 3, "indirect": 6, "wrapper": 0, "generic": 5},
    ]
    t = ev.summarize(rows)
    assert t["precision"] == 0.9 and t["strict_precision"] == 0.8
    assert t["recall"] == 9 / 12 and t["recall_incl_indirect"] == 9 / 18


def test_committed_labels_are_well_formed():
    rels = {r["name"] for r in json.loads((ROOT / "bench/releases.json").read_text())}
    for p in (ROOT / "bench/labels").glob("*.json"):
        d = json.loads(p.read_text())
        assert d["project"] in rels
        assert {h["label"] for h in d["hits"]} <= {"tp", "tp-mislabeled", "fp"}
        assert set(d["audit"]) == {"miss", "indirect", "wrapper", "generic", "out"}
        assert all(h["note"] for h in d["hits"] if h["label"] != "tp"), f"{p.name}: non-tp hits need a note"
        assert all(m["note"] for m in d["audit"]["miss"]), f"{p.name}: every miss needs a note"
