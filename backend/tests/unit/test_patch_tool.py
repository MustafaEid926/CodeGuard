import json
from pathlib import Path

import pytest

from app.core.config import Settings
from app.tools.patch_tool import (
    PatchApplicationError,
    PatchConfigurationError,
    PatchFormatError,
    PatchTool,
    PatchValidationError,
    ProposedPatch,
    UnsafeWorkspaceError,
)
from app.tools.repository_tool import RepositoryTool


@pytest.fixture
def test_settings(tmp_path: Path) -> Settings:
    return Settings(
        app_env="testing",
        repository_storage_path=tmp_path / "storage",
    )


@pytest.fixture
def repo_tool(test_settings: Settings, tmp_path: Path) -> RepositoryTool:
    return RepositoryTool(
        settings=test_settings,
        temp_workspaces_root=tmp_path / "temp_workspaces",
    )


@pytest.fixture
def patch_tool(test_settings: Settings, repo_tool: RepositoryTool) -> PatchTool:
    return PatchTool(
        settings=test_settings,
        repository_tool=repo_tool,
        max_diff_bytes=32 * 1024,
        max_changed_lines=100,
        max_line_offset=3,
    )


@pytest.fixture
def sample_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "original_repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "db.py").write_text(
        "def get_user(cursor, user_id):\n"
        '    query = f"SELECT * FROM users WHERE id = {user_id}"\n'
        "    cursor.execute(query)\n"
        "    return cursor.fetchone()\n",
        encoding="utf-8",
    )
    (repo / "app" / "crlf.py").write_bytes(
        b"line1 = 1\r\n"
        b"secret = 'hardcoded'\r\n"
        b"line3 = 3\r\n"
    )
    return repo


def _make_sqli_patch() -> ProposedPatch:
    diff = (
        "--- a/app/db.py\n"
        "+++ b/app/db.py\n"
        "@@ -1,4 +1,3 @@\n"
        " def get_user(cursor, user_id):\n"
        '-    query = f"SELECT * FROM users WHERE id = {user_id}"\n'
        "-    cursor.execute(query)\n"
        '+    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))\n'
        "     return cursor.fetchone()\n"
    )
    return ProposedPatch(
        vulnerability_id="vuln-001",
        file_path="app/db.py",
        unified_diff=diff,
        explanation="Replace interpolated SQL string with parameterized query.",
        expected_security_improvement="Prevents SQL injection (CWE-89).",
    )


# ---------------------------------------------------------
# Dry-Run Validation & Patch Application Tests
# ---------------------------------------------------------


def test_validate_patch_is_strictly_read_only(
    patch_tool: PatchTool,
    sample_repo: Path,
) -> None:
    original_before = (sample_repo / "app" / "db.py").read_text(encoding="utf-8")
    result = patch_tool.validate_patch(sample_repo, _make_sqli_patch())

    assert result.is_valid is True
    assert result.file_path == "app/db.py"
    assert result.hunks_count == 1
    assert result.lines_added == 1
    assert result.lines_removed == 2
    assert result.original_sha256 != result.patched_sha256
    assert "SELECT * FROM users WHERE id = %s" in result.canonical_diff

    # Original file must remain completely untouched after validate_patch.
    assert (sample_repo / "app" / "db.py").read_text(encoding="utf-8") == original_before


def test_apply_patch_in_new_workspace_preserves_original_repository(
    patch_tool: PatchTool,
    repo_tool: RepositoryTool,
    sample_repo: Path,
) -> None:
    original_before = (sample_repo / "app" / "db.py").read_text(encoding="utf-8")
    applied = patch_tool.apply_patch_in_new_workspace(sample_repo, _make_sqli_patch())

    # Original repository is strictly unchanged.
    assert (sample_repo / "app" / "db.py").read_text(encoding="utf-8") == original_before

    # Patched file inside temporary workspace has the fix.
    patched_text = Path(applied.applied_file_path).read_text(encoding="utf-8")
    assert 'cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))' in patched_text
    assert 'f"SELECT * FROM users' not in patched_text
    assert applied.hunks_applied == 1
    assert applied.lines_added == 1
    assert applied.lines_removed == 2

    # Must be JSON-serializable for LangGraph state persistence.
    serialized = json.dumps(applied.model_dump())
    assert "vuln-001" in serialized

    repo_tool.cleanup_temporary_workspace(applied.workspace_path)


def test_apply_patch_preserves_crlf_line_endings(
    patch_tool: PatchTool,
    repo_tool: RepositoryTool,
    sample_repo: Path,
) -> None:
    patch = ProposedPatch(
        vulnerability_id="vuln-002",
        file_path="app/crlf.py",
        unified_diff=(
            "--- a/app/crlf.py\n"
            "+++ b/app/crlf.py\n"
            "@@ -1,3 +1,4 @@\n"
            "+import os\n"
            " line1 = 1\n"
            "-secret = 'hardcoded'\n"
            "+secret = os.environ['APP_SECRET']\n"
            " line3 = 3\n"
        ),
        explanation="Load secret from environment variable.",
        expected_security_improvement="Removes hardcoded credential (CWE-798).",
    )

    applied = patch_tool.apply_patch_in_new_workspace(sample_repo, patch)
    raw_bytes = Path(applied.applied_file_path).read_bytes()

    assert b"import os\r\n" in raw_bytes
    assert b"os.environ['APP_SECRET']\r\n" in raw_bytes
    assert b"hardcoded" not in raw_bytes

    repo_tool.cleanup_temporary_workspace(applied.workspace_path)


def test_apply_patch_tolerates_small_unique_line_number_drift(
    patch_tool: PatchTool,
    repo_tool: RepositoryTool,
    sample_repo: Path,
) -> None:
    # Header says line 3 instead of line 1 (drift of 2 lines, within max_line_offset=3).
    drifted_patch = ProposedPatch(
        vulnerability_id="vuln-003",
        file_path="app/db.py",
        unified_diff=(
            "@@ -3,4 +3,3 @@\n"
            " def get_user(cursor, user_id):\n"
            '-    query = f"SELECT * FROM users WHERE id = {user_id}"\n'
            "-    cursor.execute(query)\n"
            '+    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))\n'
            "     return cursor.fetchone()\n"
        ),
        explanation="Parameterized query fix with slight header drift.",
        expected_security_improvement="Prevents SQL injection.",
    )

    applied = patch_tool.apply_patch_in_new_workspace(sample_repo, drifted_patch)
    assert "SELECT * FROM users WHERE id = %s" in Path(
        applied.applied_file_path
    ).read_text(encoding="utf-8")

    repo_tool.cleanup_temporary_workspace(applied.workspace_path)


def test_generate_unified_diff_round_trips_cleanly(
    patch_tool: PatchTool,
    sample_repo: Path,
) -> None:
    original = (sample_repo / "app" / "db.py").read_text(encoding="utf-8")
    fixed = original.replace(
        '    query = f"SELECT * FROM users WHERE id = {user_id}"\n    cursor.execute(query)',
        '    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))',
    )

    diff = PatchTool.generate_unified_diff(original, fixed, "app/db.py")
    validation = patch_tool.validate_patch(
        sample_repo,
        {
            "vulnerability_id": "vuln-roundtrip",
            "file_path": "app/db.py",
            "unified_diff": diff,
            "explanation": "Use parameterized query.",
            "expected_security_improvement": "Eliminates SQL injection.",
        },
    )

    assert validation.is_valid is True
    assert validation.lines_added == 1
    assert validation.lines_removed == 2


# ---------------------------------------------------------
# Security Boundary Tests (Original Repo Protection & Smuggling)
# ---------------------------------------------------------


def test_apply_patch_to_workspace_refuses_original_repository_path(
    patch_tool: PatchTool,
    sample_repo: Path,
) -> None:
    original_before = (sample_repo / "app" / "db.py").read_text(encoding="utf-8")

    with pytest.raises(UnsafeWorkspaceError, match="outside isolated temporary workspaces"):
        patch_tool.apply_patch_to_workspace(sample_repo, _make_sqli_patch())

    assert (sample_repo / "app" / "db.py").read_text(encoding="utf-8") == original_before


def test_patch_blocks_path_traversal(
    patch_tool: PatchTool,
    sample_repo: Path,
) -> None:
    evil_patch = ProposedPatch(
        vulnerability_id="vuln-evil",
        file_path="../../outside.py",
        unified_diff="@@ -1,1 +1,1 @@\n-a\n+b\n",
        explanation="Attempt path traversal.",
        expected_security_improvement="None.",
    )

    with pytest.raises(PatchValidationError, match="Unsafe patch file_path"):
        patch_tool.validate_patch(sample_repo, evil_patch)


def test_patch_blocks_multi_file_diff_smuggling(
    patch_tool: PatchTool,
    sample_repo: Path,
) -> None:
    smuggled_diff = (
        "--- a/app/db.py\n"
        "+++ b/app/db.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def get_user(cursor, user_id):\n"
        '-    query = f"SELECT * FROM users WHERE id = {user_id}"\n'
        '+    query = "SELECT * FROM users WHERE id = %s"\n'
        "--- a/app/crlf.py\n"
        "+++ b/app/crlf.py\n"
        "@@ -1,1 +1,1 @@\n"
        "-line1 = 1\n"
        "+line1 = 999\n"
    )
    patch = ProposedPatch(
        vulnerability_id="vuln-smuggle",
        file_path="app/db.py",
        unified_diff=smuggled_diff,
        explanation="Smuggle second file change.",
        expected_security_improvement="None.",
    )

    with pytest.raises(PatchFormatError, match="Multi-file diffs are not permitted"):
        patch_tool.validate_patch(sample_repo, patch)


def test_patch_blocks_header_path_mismatch(
    patch_tool: PatchTool,
    sample_repo: Path,
) -> None:
    mismatched_patch = ProposedPatch(
        vulnerability_id="vuln-mismatch",
        file_path="app/db.py",
        unified_diff=(
            "--- a/app/other.py\n"
            "+++ b/app/other.py\n"
            "@@ -1,1 +1,1 @@\n"
            "-a\n"
            "+b\n"
        ),
        explanation="Mismatched header.",
        expected_security_improvement="None.",
    )

    with pytest.raises(PatchFormatError, match="does not match declared target file"):
        patch_tool.validate_patch(sample_repo, mismatched_patch)


def test_patch_blocks_dev_null_file_deletion(
    patch_tool: PatchTool,
    sample_repo: Path,
) -> None:
    delete_patch = ProposedPatch(
        vulnerability_id="vuln-del",
        file_path="app/db.py",
        unified_diff=(
            "--- a/app/db.py\n"
            "+++ /dev/null\n"
            "@@ -1,1 +0,0 @@\n"
            "-def get_user(cursor, user_id):\n"
        ),
        explanation="Delete vulnerable file.",
        expected_security_improvement="None.",
    )

    with pytest.raises(PatchFormatError, match="/dev/null"):
        patch_tool.validate_patch(sample_repo, delete_patch)


# ---------------------------------------------------------
# Failure Handling & Cleanup Tests
# ---------------------------------------------------------


def test_apply_patch_in_new_workspace_cleans_up_on_mismatch_failure(
    patch_tool: PatchTool,
    repo_tool: RepositoryTool,
    sample_repo: Path,
) -> None:
    bad_context_patch = ProposedPatch(
        vulnerability_id="vuln-bad-ctx",
        file_path="app/db.py",
        unified_diff=(
            "--- a/app/db.py\n"
            "+++ b/app/db.py\n"
            "@@ -1,2 +1,2 @@\n"
            " def nonexistent_function():\n"
            "-    return 1\n"
            "+    return 2\n"
        ),
        explanation="Context does not exist.",
        expected_security_improvement="None.",
    )

    with pytest.raises(PatchApplicationError, match="does not match"):
        patch_tool.apply_patch_in_new_workspace(sample_repo, bad_context_patch)

    # No leaked temporary workspaces left behind.
    if repo_tool.temp_workspaces_root.exists():
        assert list(repo_tool.temp_workspaces_root.iterdir()) == []


def test_patch_rejects_noop_diff(
    patch_tool: PatchTool,
    sample_repo: Path,
) -> None:
    noop_patch = ProposedPatch(
        vulnerability_id="vuln-noop",
        file_path="app/db.py",
        unified_diff=(
            "--- a/app/db.py\n"
            "+++ b/app/db.py\n"
            "@@ -1,2 +1,2 @@\n"
            " def get_user(cursor, user_id):\n"
            '     query = f"SELECT * FROM users WHERE id = {user_id}"\n'
        ),
        explanation="No actual change.",
        expected_security_improvement="None.",
    )

    with pytest.raises(PatchValidationError, match="no actual code changes"):
        patch_tool.validate_patch(sample_repo, noop_patch)


def test_patch_rejects_mismatched_hunk_line_counts(
    patch_tool: PatchTool,
    sample_repo: Path,
) -> None:
    bad_counts_patch = ProposedPatch(
        vulnerability_id="vuln-counts",
        file_path="app/db.py",
        unified_diff=(
            "@@ -1,5 +1,5 @@\n"
            " def get_user(cursor, user_id):\n"
            "-    old\n"
            "+    new\n"
        ),
        explanation="Broken hunk header count.",
        expected_security_improvement="None.",
    )

    with pytest.raises(PatchFormatError, match="do not match hunk header"):
        patch_tool.validate_patch(sample_repo, bad_counts_patch)


def test_invalid_patch_tool_configuration_raises() -> None:
    with pytest.raises(PatchConfigurationError):
        PatchTool(max_diff_bytes=0)

    with pytest.raises(PatchConfigurationError):
        PatchTool(max_changed_lines=-5)

    with pytest.raises(PatchConfigurationError):
        PatchTool(max_line_offset=-1)