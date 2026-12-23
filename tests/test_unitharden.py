import json
import shutil
from pathlib import Path

from unitharden.checks import check_unit, dropin, exposure, rating
from unitharden.cli import main
from unitharden.units import apply, load_unit

EX = Path(__file__).parent.parent / "examples" / "units"


def unit(tmp_path, body, name="t.service", dropins=()):
    p = tmp_path / name
    p.write_text("[Service]\nExecStart=/bin/true\n" + body)
    if dropins:
        d = tmp_path / (name + ".d")
        d.mkdir()
        for i, text in enumerate(dropins):
            (d / f"{i:02d}.conf").write_text("[Service]\n" + text)
    return load_unit(p)


def failing(u):
    return {r.id for r in check_unit(u) if not r.ok}


def test_parser_comments_continuations_and_reset(tmp_path):
    u = unit(tmp_path, "# comment\n; also comment\nCapabilityBoundingSet=CAP_CHOWN \\\n  CAP_KILL\n"
                       "SystemCallFilter=@mount\nSystemCallFilter=\nSystemCallFilter=@system-service\n")
    assert u.words("CapabilityBoundingSet") == ["CAP_CHOWN", "CAP_KILL"]
    assert u.words("SystemCallFilter") == ["@system-service"]


def test_unhardened_unit_scores_near_ten(tmp_path):
    res = check_unit(unit(tmp_path, ""))
    assert exposure(res) >= 9 and rating(exposure(res)) == "UNSAFE"
    assert next(r for r in res if r.id == "UH01").current.startswith("runs as root")


def test_hardened_example_is_clean():
    res = check_unit(load_unit(EX / "api.service"))
    assert [r.id for r in res if not r.ok] == [] and exposure(res) == 0.0


def test_capability_sets(tmp_path):
    assert "UH14" not in failing(unit(tmp_path, "CapabilityBoundingSet=\n", "a.service"))
    assert "UH14" not in failing(unit(tmp_path, "CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n", "b.service"))
    deny = unit(tmp_path, "CapabilityBoundingSet=~CAP_SYS_ADMIN\n", "c.service")  # deny-list leaves others
    assert "CAP_SYS_PTRACE" in next(r for r in check_unit(deny) if r.id == "UH14").current
    amb = unit(tmp_path, "AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_SYS_ADMIN\n", "d.service")
    assert next(r for r in check_unit(amb) if r.id == "UH15").current == "CAP_SYS_ADMIN"


def test_partial_protect_system_earns_partial_credit(tmp_path):
    none = exposure(check_unit(unit(tmp_path, "", "n.service")))
    full = exposure(check_unit(unit(tmp_path, "ProtectSystem=full\n", "f.service")))
    strict = exposure(check_unit(unit(tmp_path, "ProtectSystem=strict\n", "s.service")))
    assert none > full > strict


def test_dynamic_user_implies_related_protections(tmp_path):
    f = failing(unit(tmp_path, "DynamicUser=yes\n"))
    assert not {"UH01", "UH02", "UH04", "UH05", "UH13"} & f


def test_dropins_override_and_are_reported(tmp_path):
    u = unit(tmp_path, "User=app\nProtectSystem=strict\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n",
             dropins=["ProtectSystem=\nUser=root\n", "CapabilityBoundingSet=CAP_SYS_ADMIN\n"])
    f = failing(u)
    assert {"UH01", "UH03", "UH14"} <= f  # bounding sets merge, so the drop-in adds CAP_SYS_ADMIN
    assert u.origin[("Service", "User")] == "00.conf:3"


def test_generated_dropin_fixes_the_unit(tmp_path):
    u = load_unit(EX / "web.service")
    text = dropin(u, check_unit(u))
    assert "CapabilityBoundingSet=\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE" in text  # reset, then allow
    apply(u, _write(tmp_path / "50-hardening.conf", text))
    assert exposure(check_unit(u)) == 0.0


def _write(p, text):
    p.write_text(text)
    return p


def test_cli_end_to_end(tmp_path):
    units = tmp_path / "units"
    shutil.copytree(EX, units)
    js, out = tmp_path / "r.json", tmp_path / "fix"
    assert main([str(units), "--json", str(js), "--write-dropins", str(out)]) == 1
    rows = {r["unit"]: r for r in json.loads(js.read_text())}
    assert rows["api.service"]["rating"] == "OK"
    assert rows["worker.service"]["rating"] == "UNSAFE"
    assert any("User" in w for w in rows["backup.service"]["weakened_by_dropin"])
    assert not (out / "api.service.d").exists() and (out / "worker.service.d" / "50-hardening.conf").exists()
    assert main([str(units / "api.service"), "--md", str(tmp_path / "a.md")]) == 0
    assert main([str(tmp_path / "missing.service")]) == 2
