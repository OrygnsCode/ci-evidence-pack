import gzip
import io
import json
import subprocess
import tarfile

import pytest
from typer.testing import CliRunner

from ci_evidence_pack.cli import app
from ci_evidence_pack.pack import collect_git_info, create_bundle
from ci_evidence_pack.sbom import make_reproducible
from ci_evidence_pack.verify import verify_bundle


def pack(repo, out, includes, name="b.tar.gz", sbom="none"):
    return create_bundle(repo, out, name, includes, [], sbom, False, False, False, None, None)["bundle_path"]


def check(path):
    from pathlib import Path
    return verify_bundle(Path(path), None, None, None, None)


def files_in(path):
    with tarfile.open(path) as tar:
        return {m.name: tar.extractfile(m).read() for m in tar if m.isfile()}


def write_bundle(path, files):
    """A bundle with exactly these entries, whatever this system would allow on disk."""
    with open(path, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as gz, tarfile.open(fileobj=gz, mode="w:") as tar:
        for name, content in files:
            info = tarfile.TarInfo(name)
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
    return path


def manifest_for(files, separator="/"):
    from hashlib import sha256
    return "".join(f"{sha256(c).hexdigest()}  {n.replace('/', separator)}\n" for n, c in files).encode()


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    (root / "dist" / "deep").mkdir(parents=True)
    (root / "dist" / "app.bin").write_bytes(b"app")
    (root / "dist" / "deep" / "notes.txt").write_bytes(b"notes")
    return root


def test_manifest_and_inputs_use_forward_slashes_everywhere(repo, tmp_path):
    files = files_in(pack(repo, tmp_path / "out", ["dist"]))
    listed = [line.split("  ", 1)[1] for line in files["manifest/sha256sum.txt"].decode().splitlines()]
    assert "artifacts/dist/deep/notes.txt" in listed
    assert not any("\\" in name for name in listed)
    assert b"\r" not in files["manifest/sha256sum.txt"] + files["manifest/inputs.json"] + files["metadata/metadata.json"]


def test_a_bundle_made_by_an_earlier_version_on_windows_still_verifies(tmp_path):
    files = [("artifacts/dist/app.bin", b"app"), ("metadata/run.json", b"{}")]
    old = write_bundle(tmp_path / "old.tar.gz", files + [("manifest/sha256sum.txt", manifest_for(files, "\\").replace(b"\n", b"\r\n"))])
    assert check(old)["manifest_verified"] is True


def test_names_that_only_some_systems_allow_verify_anywhere(tmp_path):
    files = [("artifacts/README", b"one"), ("artifacts/readme", b"two"), ("artifacts/a:b?.txt", b"three"), ("artifacts/aux.txt", b"four"), ("artifacts/trailing ", b"five")]
    good = write_bundle(tmp_path / "good.tar.gz", files + [("manifest/sha256sum.txt", manifest_for(files))])
    assert check(good) ["error"] is None
    bad = write_bundle(tmp_path / "bad.tar.gz", [files[0], ("artifacts/readme", b"changed")] + files[2:] + [("manifest/sha256sum.txt", manifest_for(files))])
    assert "Hash mismatch for artifacts/readme" in check(bad)["error"]


@pytest.mark.parametrize("name", ["/etc/passwd", "../x", "artifacts/../../x", "C:/x", "C:\\x", "\\\\server\\x", "artifacts\\..\\..\\x"])
def test_paths_that_leave_the_bundle_are_refused_on_every_system(tmp_path, name):
    files = [(name, b"x")]
    assert "Unsafe" in check(write_bundle(tmp_path / "x.tar.gz", files + [("manifest/sha256sum.txt", manifest_for(files))]))["error"]


def test_the_same_file_twice_is_refused(tmp_path):
    files = [("artifacts/a", b"what the list says")]
    assert "twice" in check(write_bundle(tmp_path / "x.tar.gz", [("artifacts/a", b"what a reader sees first")] + files + [("manifest/sha256sum.txt", manifest_for(files))]))["error"]


def test_ds_store_never_gets_in_and_is_not_overlooked(repo, tmp_path):
    (repo / "dist" / ".DS_Store").write_bytes(b"finder")
    bundle = pack(repo, tmp_path / "out", ["dist"])
    assert check(bundle)["manifest_verified"] is True
    files = files_in(bundle)
    assert not any(name.endswith(".DS_Store") for name in files)
    slipped = write_bundle(tmp_path / "slipped.tar.gz", list(files.items()) + [("artifacts/.DS_Store", b"payload")])
    assert "Unexpected file in bundle: artifacts/.DS_Store" in check(slipped)["error"]


def test_packing_the_output_folder_again_leaves_the_last_bundle_out(repo):
    first = pack(repo, repo / "dist", ["dist"], "ci-evidence-pack_repo_nosha_local.tar.gz")
    names = set(files_in(first))
    (repo / "dist" / "custom.tar.gz.sig").write_bytes(b"old signature")
    second = pack(repo, repo / "dist", ["dist"], "custom.tar.gz")
    third = pack(repo, repo / "dist", ["dist"], "custom.tar.gz")
    assert set(files_in(second)) == set(files_in(third)) == names
    assert check(third)["manifest_verified"] is True


def test_somebody_elses_archive_in_the_output_folder_is_kept(repo):
    (repo / "dist" / "release.tar.gz").write_bytes(b"the real thing")
    assert "artifacts/dist/release.tar.gz" in files_in(pack(repo, repo / "dist", ["dist"]))


def test_the_default_parts_list_is_reproducible_when_a_date_is_given(repo, tmp_path, monkeypatch):
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1700000000")
    (repo / "setup.py").write_text("")
    a, b = (open(pack(repo, tmp_path / d, ["dist"], sbom="cyclonedx"), "rb").read() for d in ("one", "two"))
    assert a == b
    sbom = json.loads(files_in(tmp_path / "one" / "b.tar.gz")["sbom/sbom.cdx.json"])
    assert sbom["components"] and "serialNumber" not in sbom
    assert sbom["metadata"]["timestamp"] == "2023-11-14T22:13:20Z"


def test_without_a_date_the_parts_list_keeps_its_own_time(tmp_path, monkeypatch):
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    original = '{"serialNumber": "urn:uuid:1", "metadata": {"timestamp": "2026-01-02T03:04:05Z"}}'
    (tmp_path / "s.json").write_text(original)
    make_reproducible(tmp_path / "s.json")
    assert (tmp_path / "s.json").read_text() == original


def test_the_branch_comes_from_the_ci_system_when_git_only_knows_the_commit(repo, monkeypatch):
    from ci_evidence_pack.pack import BRANCH_VARIABLES
    for name in BRANCH_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    git = lambda *a: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *a], cwd=repo, check=True, capture_output=True)
    git("init", "-q", "-b", "main"); git("add", "."); git("commit", "-qm", "x")
    assert collect_git_info(repo)["branch"] == "main"
    git("checkout", "-q", "--detach")
    assert "branch" not in collect_git_info(repo)
    monkeypatch.setenv("GITHUB_REF_NAME", "7/merge")
    assert collect_git_info(repo)["branch"] == "7/merge"
    monkeypatch.setenv("GITHUB_HEAD_REF", "fix-login")
    assert collect_git_info(repo)["branch"] == "fix-login"


def test_an_unchecked_signature_is_pointed_out(repo, tmp_path):
    bundle = pack(repo, tmp_path, ["dist"])
    assert "signature_note" not in check(bundle)
    (tmp_path / "b.tar.gz.sig").write_bytes(b"anything")
    assert "not checked" in check(bundle)["signature_note"]
    result = CliRunner().invoke(app, ["verify", bundle, "--quiet"])
    assert result.exit_code == 0
    assert "OK" in result.output and "--sig b.tar.gz.sig --cert b.tar.gz.crt" in result.output
