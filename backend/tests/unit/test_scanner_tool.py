import json
from pathlib import Path
import subprocess
from typing import Any

import pytest

from app.core.config import Settings
from app.tools.repository_tool import RepositoryNotFoundError, RepositoryTool
from app.tools.scanner_tool import (
    ScannerConfigurationError,
    ScannerExecutionError,
    ScannerNotAvailableError,
    ScannerOutputParseError,
    ScannerTimeoutError,
    ScannerTool,
)


@pytest.fixture
def test_settings(tmp_path: Path) -> Settings:
    return Settings(
        app_env="testing",
        repository_storage_path=tmp_path / "storage",
    )


@pytest.fixture
def sample_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "vuln_repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "db.py").write_text(
        "def get_user(cursor, user_id):\n"
        "    query = f'SELECT * FROM users WHERE id = {user_id}'\n"
        "    return cursor.execute(query)\n",
        encoding="utf-8",
    )
    (repo / "app" / "auth.py").write_text(
        "import hashlib\n"
        "def hash_pw(pw):\n"
        "    return hashlib.md5(pw.encode()).hexdigest()\n",
        encoding="utf-8",
    )
    return repo


@pytest.fixture
def scanner_tool(test_settings: Settings) -> ScannerTool:
    repo_tool = RepositoryTool(settings=test_settings)
    return ScannerTool(
        settings=test_settings,
        repository_tool=repo_tool,
        timeout_seconds=30,
    )


def _make_completed_process(
    stdout: str,
    *,
    stderr: str = "",
    returncode: int = 0,
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=["semgrep", "scan", "--json"],
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


# ---------------------------------------------------------
# Normalization & Fallback Tests
# ---------------------------------------------------------


def test_scan_repository_normalizes_and_sorts_findings(
    scanner_tool: ScannerTool,
    sample_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    semgrep_payload: dict[str, Any] = {
        "results": [
            {
                "check_id": "python.lang.security.insecure-hash-algorithms-md5",
                "path": "app/auth.py",
                "start": {"line": 3, "col": 12},
                "end": {"line": 3, "col": 38},
                "extra": {
                    "message": "Detected MD5 hash algorithm which is insecure.",
                    "severity": "WARNING",
                    "lines": "    return hashlib.md5(pw.encode()).hexdigest()",
                    "metadata": {
                        "cwe": "CWE-327: Use of a Broken or Risky Cryptographic Algorithm",
                        "owasp": "A02:2021 - Cryptographic Failures",
                        "confidence": "MEDIUM",
                        "references": ["https://owasp.org/Top10/A02_2021-Cryptographic_Failures/"],
                    },
                },
            },
            {
                "check_id": "python.lang.security.audit.formatted-sql-query",
                "path": "app/db.py",
                "start": {"line": 2, "col": 5},
                "end": {"line": 3, "col": 33},
                "extra": {
                    "message": "Formatted SQL query may allow SQL injection.",
                    "severity": "ERROR",
                    "lines": "requires login",
                    "metadata": {
                        "cwe": ["CWE-89: Improper Neutralization of Special Elements used in an SQL Command"],
                        "owasp": ["A03:2021 - Injection"],
                        "confidence": "HIGH",
                    },
                },
            },
        ],
        "errors": [],
        "paths": {"scanned": ["app/db.py", "app/auth.py"]},
    }

    monkeypatch.setattr("app.tools.scanner_tool.shutil.which", lambda _: "/usr/bin/semgrep")
    monkeypatch.setattr(
        "app.tools.scanner_tool.subprocess.run",
        lambda *args, **kwargs: _make_completed_process(json.dumps(semgrep_payload)),
    )

    result = scanner_tool.scan_repository(sample_repo)

    assert result.total_findings == 2
    assert result.scanned_files_count == 2
    assert result.severity_counts == {
        "CRITICAL": 0,
        "HIGH": 1,
        "MEDIUM": 1,
        "LOW": 0,
        "INFO": 0,
    }

    # HIGH finding must be sorted before MEDIUM finding.
    first, second = result.findings
    assert first.severity == "HIGH"
    assert first.confidence == "HIGH"
    assert first.cwe_id == "CWE-89"
    assert first.title == "Formatted SQL Query"
    assert first.file_path == "app/db.py"
    assert first.start_line == 2
    assert first.end_line == 3
    # Fallback read from disk because Semgrep returned "requires login".
    assert "SELECT * FROM users" in first.code_snippet

    assert second.severity == "MEDIUM"
    assert second.cwe_id == "CWE-327"
    assert second.owasp_categories == ["A02:2021 - Cryptographic Failures"]

    # Must be JSON-serializable for LangGraph state persistence.
    serialized = json.dumps(result.model_dump())
    assert "CWE-89" in serialized


def test_scan_repository_deduplicates_identical_findings(
    scanner_tool: ScannerTool,
    sample_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    duplicate_finding = {
        "check_id": "python.security.sql-injection",
        "path": "app/db.py",
        "start": {"line": 2, "col": 1},
        "end": {"line": 2, "col": 40},
        "extra": {
            "message": "SQL injection risk.",
            "severity": "ERROR",
            "lines": "query = f'SELECT *'",
            "metadata": {"cwe": "CWE-89"},
        },
    }
    payload = {"results": [duplicate_finding, duplicate_finding], "errors": []}

    monkeypatch.setattr("app.tools.scanner_tool.shutil.which", lambda _: "/usr/bin/semgrep")
    monkeypatch.setattr(
        "app.tools.scanner_tool.subprocess.run",
        lambda *args, **kwargs: _make_completed_process(json.dumps(payload)),
    )

    result = scanner_tool.scan_repository(sample_repo)
    assert result.total_findings == 1


# ---------------------------------------------------------
# Security & Input Validation Tests
# ---------------------------------------------------------


@pytest.mark.parametrize(
    "bad_rulesets",
    [
        [],
        [""],
        ["--config=evil"],
        ["-e", "evil"],
        ["p/security; rm -rf /"],
        ["nonexistent_local_rules.yml"],
    ],
)
def test_scan_repository_rejects_invalid_or_injected_rulesets(
    scanner_tool: ScannerTool,
    sample_repo: Path,
    bad_rulesets: list[str],
) -> None:
    with pytest.raises(ScannerConfigurationError):
        scanner_tool.scan_repository(sample_repo, rulesets=bad_rulesets)


def test_scan_repository_accepts_local_yaml_rule_file(
    scanner_tool: ScannerTool,
    sample_repo: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rule_file = tmp_path / "custom_rule.yml"
    rule_file.write_text("rules: []\n", encoding="utf-8")

    captured_cmd: list[str] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured_cmd.extend(cmd)
        assert kwargs["shell"] is False
        return _make_completed_process(json.dumps({"results": [], "errors": []}))

    monkeypatch.setattr("app.tools.scanner_tool.shutil.which", lambda _: "/usr/bin/semgrep")
    monkeypatch.setattr("app.tools.scanner_tool.subprocess.run", fake_run)

    result = scanner_tool.scan_repository(sample_repo, rulesets=[str(rule_file)])

    assert result.total_findings == 0
    assert str(rule_file.resolve()) in captured_cmd
    assert "--metrics=off" in captured_cmd


def test_scan_repository_strips_secrets_from_subprocess_env(
    scanner_tool: ScannerTool,
    sample_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SECRET_KEY", "super-secret-jwt-key")
    monkeypatch.setenv("LLM_API_KEY", "sk-live-secret")
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@localhost/db")

    captured_env: dict[str, str] = {}

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured_env.update(kwargs["env"])
        return _make_completed_process(json.dumps({"results": [], "errors": []}))

    monkeypatch.setattr("app.tools.scanner_tool.shutil.which", lambda _: "/usr/bin/semgrep")
    monkeypatch.setattr("app.tools.scanner_tool.subprocess.run", fake_run)

    scanner_tool.scan_repository(sample_repo)

    assert "SECRET_KEY" not in captured_env
    assert "LLM_API_KEY" not in captured_env
    assert "DATABASE_URL" not in captured_env
    assert captured_env["SEMGREP_SEND_METRICS"] == "off"


def test_scan_repository_ignores_finding_escaping_repo_root(
    scanner_tool: ScannerTool,
    sample_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = {
        "results": [
            {
                "check_id": "test.rule",
                "path": "../../outside_secret.py",
                "start": {"line": 1},
                "end": {"line": 1},
                "extra": {"message": "Escaped path", "severity": "ERROR"},
            }
        ],
        "errors": [],
    }

    monkeypatch.setattr("app.tools.scanner_tool.shutil.which", lambda _: "/usr/bin/semgrep")
    monkeypatch.setattr(
        "app.tools.scanner_tool.subprocess.run",
        lambda *args, **kwargs: _make_completed_process(json.dumps(payload)),
    )

    result = scanner_tool.scan_repository(sample_repo)
    assert result.total_findings == 0
    assert len(result.errors) == 1
    assert "outside repository boundary" in result.errors[0].message


# ---------------------------------------------------------
# Failure Handling Tests
# ---------------------------------------------------------


def test_scan_repository_missing_repo_raises(
    scanner_tool: ScannerTool,
    tmp_path: Path,
) -> None:
    with pytest.raises(RepositoryNotFoundError):
        scanner_tool.scan_repository(tmp_path / "missing_repo")


def test_scan_repository_missing_binary_raises(
    scanner_tool: ScannerTool,
    sample_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("app.tools.scanner_tool.shutil.which", lambda _: None)

    with pytest.raises(ScannerNotAvailableError):
        scanner_tool.scan_repository(sample_repo)


def test_scan_repository_timeout_raises(
    scanner_tool: ScannerTool,
    sample_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_timeout(*args: Any, **kwargs: Any) -> None:
        raise subprocess.TimeoutExpired(cmd=["semgrep"], timeout=30)

    monkeypatch.setattr("app.tools.scanner_tool.shutil.which", lambda _: "/usr/bin/semgrep")
    monkeypatch.setattr("app.tools.scanner_tool.subprocess.run", fake_timeout)

    with pytest.raises(ScannerTimeoutError):
        scanner_tool.scan_repository(sample_repo)


def test_scan_repository_fatal_exit_code_raises(
    scanner_tool: ScannerTool,
    sample_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("app.tools.scanner_tool.shutil.which", lambda _: "/usr/bin/semgrep")
    monkeypatch.setattr(
        "app.tools.scanner_tool.subprocess.run",
        lambda *args, **kwargs: _make_completed_process(
            "",
            stderr="Invalid rule syntax",
            returncode=2,
        ),
    )

    with pytest.raises(ScannerExecutionError, match="fatal code 2"):
        scanner_tool.scan_repository(sample_repo)


def test_scan_repository_invalid_json_raises(
    scanner_tool: ScannerTool,
    sample_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("app.tools.scanner_tool.shutil.which", lambda _: "/usr/bin/semgrep")
    monkeypatch.setattr(
        "app.tools.scanner_tool.subprocess.run",
        lambda *args, **kwargs: _make_completed_process("not-valid-json"),
    )

    with pytest.raises(ScannerOutputParseError):
        scanner_tool.scan_repository(sample_repo)