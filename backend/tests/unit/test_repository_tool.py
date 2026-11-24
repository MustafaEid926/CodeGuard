import os
from pathlib import Path
import stat
import zipfile

import pytest

from app.core.config import Settings
from app.tools.repository_tool import (
    FileReadError,
    PathTraversalError,
    RepositoryNotFoundError,
    RepositoryTool,
    UnsafeArchiveError,
)


@pytest.fixture
def test_settings(tmp_path: Path) -> Settings:
    """Create isolated Settings pointing to pytest's tmp_path."""
    return Settings(
        app_env="testing",
        repository_storage_path=tmp_path / "storage",
        max_upload_size_mb=1,
    )


@pytest.fixture
def repo_tool(test_settings: Settings, tmp_path: Path) -> RepositoryTool:
    """Create a RepositoryTool instance bound to temporary directories."""
    return RepositoryTool(
        settings=test_settings,
        temp_workspaces_root=tmp_path / "temp_workspaces",
        max_extracted_files=50,
        max_extracted_size_bytes=50 * 1024,  # 50 KB for fast zip-bomb tests
        max_file_read_bytes=1024,
    )


@pytest.fixture
def sample_repo(tmp_path: Path) -> Path:
    """Build a small multi-language sample repository."""
    repo = tmp_path / "sample_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    (repo / "node_modules" / "pkg").mkdir(parents=True)
    (repo / ".git").mkdir(parents=True)

    (repo / "src" / "app.py").write_text(
        "line 1\nline 2\nline 3\nline 4\nline 5\n",
        encoding="utf-8",
    )
    (repo / "src" / "utils.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (repo / "src" / "index.ts").write_text("export const x = 1;\n", encoding="utf-8")
    (repo / "tests" / "test_app.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    (repo / "pytest.ini").write_text("[pytest]\n", encoding="utf-8")
    (repo / "node_modules" / "pkg" / "ignored.js").write_text("console.log(1);\n", encoding="utf-8")
    (repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")

    return repo


# ---------------------------------------------------------
# Path Validation Tests
# ---------------------------------------------------------


def test_resolve_safe_path_valid(repo_tool: RepositoryTool, sample_repo: Path) -> None:
    resolved = repo_tool.resolve_safe_path(sample_repo, "src/app.py")
    assert resolved == (sample_repo / "src" / "app.py").resolve()


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "../outside.txt",
        "src/../../outside.txt",
        "/etc/passwd",
        "C:\\Windows\\System32\\cmd.exe",
        "src/app.py\x00.txt",
        ".",
    ],
)
def test_resolve_safe_path_blocks_traversal(
    repo_tool: RepositoryTool,
    sample_repo: Path,
    bad_path: str,
) -> None:
    with pytest.raises(PathTraversalError):
        repo_tool.resolve_safe_path(sample_repo, bad_path)


def test_resolve_safe_path_blocks_symlink_escape(
    repo_tool: RepositoryTool,
    sample_repo: Path,
    tmp_path: Path,
) -> None:
    outside_file = tmp_path / "secret.txt"
    outside_file.write_text("secret", encoding="utf-8")
    symlink_path = sample_repo / "src" / "escape.txt"

    try:
        os.symlink(outside_file, symlink_path)
    except OSError:
        pytest.skip("OS does not permit creating symlinks in this environment.")

    with pytest.raises(PathTraversalError):
        repo_tool.resolve_safe_path(sample_repo, "src/escape.txt")


# ---------------------------------------------------------
# Repository Inspection Tests
# ---------------------------------------------------------


def test_inspect_repository_detects_languages_and_tests(
    repo_tool: RepositoryTool,
    sample_repo: Path,
) -> None:
    result = repo_tool.inspect_repository(sample_repo)

    assert result.primary_language == "python"
    assert result.has_tests is True
    assert "pytest" in result.test_frameworks
    assert result.total_files == 5  # Excludes .git and node_modules
    assert all("node_modules" not in entry for entry in result.file_tree)
    assert all(".git/" not in entry for entry in result.file_tree)
    assert result.tree_truncated is False

    langs = {item.language: item.file_count for item in result.detected_languages}
    assert langs == {"python": 3, "typescript": 1}


def test_inspect_repository_truncates_file_tree(
    repo_tool: RepositoryTool,
    sample_repo: Path,
) -> None:
    result = repo_tool.inspect_repository(sample_repo, max_tree_entries=2)
    assert len(result.file_tree) == 2
    assert result.tree_truncated is True


def test_inspect_repository_missing_root(
    repo_tool: RepositoryTool,
    tmp_path: Path,
) -> None:
    with pytest.raises(RepositoryNotFoundError):
        repo_tool.inspect_repository(tmp_path / "does_not_exist")


# ---------------------------------------------------------
# Controlled File Reading Tests
# ---------------------------------------------------------


def test_read_file_and_snippet(
    repo_tool: RepositoryTool,
    sample_repo: Path,
) -> None:
    full_text = repo_tool.read_file(sample_repo, "src/app.py")
    assert "line 3" in full_text

    snippet = repo_tool.read_file_snippet(
        sample_repo,
        "src/app.py",
        start_line=2,
        end_line=3,
        context_lines=1,
    )
    assert snippet.file_path == "src/app.py"
    assert snippet.start_line == 1
    assert snippet.end_line == 4
    assert snippet.total_lines == 5
    assert snippet.content == "line 1\nline 2\nline 3\nline 4"


def test_read_file_rejects_binary(
    repo_tool: RepositoryTool,
    sample_repo: Path,
) -> None:
    binary_file = sample_repo / "src" / "blob.bin"
    binary_file.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00")

    with pytest.raises(FileReadError, match="Binary"):
        repo_tool.read_file(sample_repo, "src/blob.bin")


def test_read_file_rejects_oversized(
    repo_tool: RepositoryTool,
    sample_repo: Path,
) -> None:
    big_file = sample_repo / "src" / "large.py"
    big_file.write_text("a" * 2048, encoding="utf-8")

    with pytest.raises(FileReadError, match="exceeds read limit"):
        repo_tool.read_file(sample_repo, "src/large.py")


# ---------------------------------------------------------
# Safe ZIP Extraction Tests
# ---------------------------------------------------------


def test_extract_zip_archive_valid(
    repo_tool: RepositoryTool,
    tmp_path: Path,
) -> None:
    zip_file = tmp_path / "valid.zip"
    with zipfile.ZipFile(zip_file, "w") as zf:
        zf.writestr("app/main.py", "print('hello')\n")
        zf.writestr("README.md", "# Demo\n")

    dest = tmp_path / "extracted_ok"
    result = repo_tool.extract_zip_archive(zip_file, dest)

    assert result.extracted_file_count == 2
    assert (dest / "app" / "main.py").read_text(encoding="utf-8") == "print('hello')\n"


def test_extract_zip_blocks_zip_slip(
    repo_tool: RepositoryTool,
    tmp_path: Path,
) -> None:
    zip_file = tmp_path / "zip_slip.zip"
    with zipfile.ZipFile(zip_file, "w") as zf:
        zf.writestr("../../pwned.txt", "evil")

    dest = tmp_path / "extracted_slip"
    with pytest.raises(UnsafeArchiveError, match="traversal"):
        repo_tool.extract_zip_archive(zip_file, dest)

    assert not dest.exists()
    assert not (tmp_path / "pwned.txt").exists()


def test_extract_zip_blocks_symlink_entry(
    repo_tool: RepositoryTool,
    tmp_path: Path,
) -> None:
    zip_file = tmp_path / "symlink.zip"
    with zipfile.ZipFile(zip_file, "w") as zf:
        info = zipfile.ZipInfo("evil_link")
        info.create_system = 3  # Unix
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, "/etc/passwd")

    dest = tmp_path / "extracted_symlink"
    with pytest.raises(UnsafeArchiveError, match="symlink"):
        repo_tool.extract_zip_archive(zip_file, dest)

    assert not dest.exists()


def test_extract_zip_blocks_zip_bomb(
    repo_tool: RepositoryTool,
    tmp_path: Path,
) -> None:
    zip_file = tmp_path / "bomb.zip"
    with zipfile.ZipFile(zip_file, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        # 100 KB of zeros compresses tiny, but exceeds our 50 KB extraction cap.
        zf.writestr("huge.txt", "0" * (100 * 1024))

    dest = tmp_path / "extracted_bomb"
    with pytest.raises(UnsafeArchiveError, match="maximum allowed size"):
        repo_tool.extract_zip_archive(zip_file, dest)

    assert not dest.exists()


def test_extract_zip_blocks_excessive_file_count(
    repo_tool: RepositoryTool,
    tmp_path: Path,
) -> None:
    zip_file = tmp_path / "many_files.zip"
    with zipfile.ZipFile(zip_file, "w") as zf:
        for idx in range(55):  # Exceeds fixture limit of 50
            zf.writestr(f"file_{idx}.txt", "x")

    dest = tmp_path / "extracted_many"
    with pytest.raises(UnsafeArchiveError, match="maximum file count"):
        repo_tool.extract_zip_archive(zip_file, dest)

    assert not dest.exists()


# ---------------------------------------------------------
# Temporary Workspace Tests
# ---------------------------------------------------------


def test_temporary_workspace_preserves_original_and_cleans_up(
    repo_tool: RepositoryTool,
    sample_repo: Path,
) -> None:
    temp_ws = repo_tool.create_temporary_workspace(sample_repo, workspace_prefix="scan")

    assert temp_ws.exists()
    assert not (temp_ws / ".git").exists()

    # Mutating the temporary copy must never alter the original repository.
    (temp_ws / "src" / "app.py").write_text("MODIFIED", encoding="utf-8")
    assert "line 1" in (sample_repo / "src" / "app.py").read_text(encoding="utf-8")

    repo_tool.cleanup_temporary_workspace(temp_ws)
    assert not temp_ws.exists()


def test_cleanup_temporary_workspace_refuses_outside_path(
    repo_tool: RepositoryTool,
    sample_repo: Path,
) -> None:
    with pytest.raises(PathTraversalError):
        repo_tool.cleanup_temporary_workspace(sample_repo)