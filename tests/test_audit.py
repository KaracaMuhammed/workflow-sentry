from workflow_sentry.audit import audit_text


def test_flags_unpinned_action_and_missing_permissions():
    findings = audit_text("name: CI\njobs:\n  test:\n    steps:\n      - uses: actions/checkout@v4\n")
    assert {f.rule for f in findings} == {"WS001", "WS002"}


def test_accepts_sha_pinned_and_local_actions():
    findings = audit_text("permissions:\n  contents: read\nsteps:\n  - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567\n  - uses: ./custom-action\n")
    assert not any(f.rule == "WS002" for f in findings)


def test_flags_pull_request_target_and_write_permission():
    findings = audit_text("permissions:\n  contents: write\non:\n  pull_request_target:\njobs: {}\n")
    assert {f.rule for f in findings} == {"WS003", "WS004"}


def test_flags_direct_shell_interpolation():
    findings = audit_text("permissions:\n  contents: read\nsteps:\n  - run: echo ${{ github.event.issue.title }}\n")
    assert len(findings) == 1
    assert findings[0].rule == "WS005"
    assert findings[0].severity == "error"


def test_no_findings_for_basic_hardened_workflow():
    findings = audit_text("permissions:\n  contents: read\njobs:\n  test:\n    steps:\n      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567\n")
    assert findings == []
