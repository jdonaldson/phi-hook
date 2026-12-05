"""Hook tests with SYNTHETIC hook inputs (all values invented). Run: python3 tests/test_hook.py"""
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOOK = os.path.join(ROOT, "phi_guard", "hook.py")
VALUES = ["00412377", "88812", "03/14/1961", "123-45-6789"]
PHI_TEXT = "MRN: 00412377\nCaseID=88812\nDOB: 03/14/1961\nSSN 123-45-6789\n"
ENV = dict(os.environ, PHI_GUARD_CONFIG="/nonexistent")


def run(inp):
    p = subprocess.run([sys.executable, "-I", HOOK], input=json.dumps(inp) if not isinstance(inp, str) else inp,
                       capture_output=True, text=True, env=ENV)
    return p.returncode, (json.loads(p.stdout) if p.stdout.strip() else None), p.stdout + p.stderr


def bash(stdout="", stderr=""):
    return {"hook_event_name": "PostToolUse", "tool_name": "Bash",
            "tool_response": {"stdout": stdout, "stderr": stderr, "interrupted": False, "isImage": False}}


def test_bash_clean_passes():
    rc, out, _ = run(bash("rows 120000\npo_number,item_id\n"))
    assert rc == 0 and out is None


def test_bash_phi_replaced_value_free():
    _, out, raw = run(bash(PHI_TEXT))
    u = out["hookSpecificOutput"]["updatedToolOutput"]
    assert set(u) == {"stdout", "stderr", "interrupted", "isImage"} and "withheld" in u["stdout"]
    assert not any(v in raw for v in VALUES)


def test_bash_header_only_withheld():
    assert run(bash("patient_name,dob,case_id\n"))[1] is not None


def test_bash_stderr_withheld():
    _, out, raw = run(bash(stderr=PHI_TEXT))
    assert out is not None and "00412377" not in raw


def test_bash_failed_call_string():
    _, out, raw = run({"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_response": "error: " + PHI_TEXT})
    assert isinstance(out["hookSpecificOutput"]["updatedToolOutput"], str) and "00412377" not in raw


def test_read_gate():
    with tempfile.TemporaryDirectory() as d:
        bad, good = os.path.join(d, "x.csv"), os.path.join(d, "y.csv")
        open(bad, "w").write(PHI_TEXT)
        open(good, "w").write("po_number,qty\n1,2\n")
        _, out, raw = run({"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": bad}})
        assert out["hookSpecificOutput"]["permissionDecision"] == "deny" and not any(v in raw for v in VALUES)
        assert run({"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": good}})[1] is None


def test_read_own_package_exempt():
    assert run({"hook_event_name": "PreToolUse", "tool_name": "Read",
                "tool_input": {"file_path": os.path.join(ROOT, "phi_guard", "scanner.py")}})[1] is None


def test_other_events_and_bad_input():
    assert run({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "echo MRN: 1234"}})[1] is None
    rc, out, _ = run("not json")
    assert rc == 0 and out is None


if __name__ == "__main__":
    fails = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print("ok  ", name)
            except AssertionError as e:
                fails += 1
                print("FAIL", name, "-", e)
    sys.exit(1 if fails else 0)
