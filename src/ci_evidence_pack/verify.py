import hashlib
import shutil
import tarfile
import logging
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Optional, Dict, Any, Tuple
from .util import run_command


def check_member(member: tarfile.TarInfo) -> None:
    """Refuses anything that is not a plain file or folder with a path inside the bundle, on any system."""
    for kind in (PurePosixPath(member.name), PureWindowsPath(member.name)):
        if kind.is_absolute() or kind.drive or kind.root:
            raise Exception(f"Unsafe absolute path: {member.name}")
        if ".." in kind.parts:
            raise Exception(f"Unsafe path traversal: {member.name}")
    if member.issym() or member.islnk():
        raise Exception(f"Unsafe symlink/hardlink blocked: {member.name}")
    if not (member.isfile() or member.isdir()):
        raise Exception(f"Unsafe special file blocked: {member.name}")


def safe_extract(tar: tarfile.TarFile, path: Path):
    """
    Extracts tarfile member safely, preventing path traversal.
    """
    for member in tar.getmembers():
        check_member(member)
        tar.extract(member, path=path, set_attrs=False) # set_attrs=False avoids permission issues

def verify_cosign(
    bundle_path: Path, 
    sig_path: Path, 
    cert_path: Path, 
    identity: Optional[str], 
    issuer: Optional[str]
) -> None:
    if not shutil.which("cosign"):
        logging.warning("Cosign not found; cannot verify signature.")
        # Fail or just warn? Prompt: "return exit code 0.. 2 on evidence invalid .. 1 on runtime".
        # If user PROVIDED sig+cert, they expect verification.
        raise RuntimeError("Cosign binary missing.")

    cmd = [
        "cosign", "verify-blob",
        "--certificate", str(cert_path),
        "--signature", str(sig_path),
        str(bundle_path)
    ]
    if identity:
        cmd.extend(["--certificate-identity", identity])
    if issuer:
        cmd.extend(["--certificate-oidc-issuer", issuer])

    try:
        run_command(cmd)
        logging.info("Signature Verified.")
    except Exception:
        logging.error("Signature verification failed.")
        raise RuntimeError("Signature INVALID.")

MANIFEST = "manifest/sha256sum.txt"


def read_bundle(tar: tarfile.TarFile) -> Tuple[Dict[str, str], str]:
    """
    Hashes every file straight out of the archive. Nothing is written to disk, so names
    that one system allows and another does not cannot change the result.
    """
    hashes: Dict[str, str] = {}
    manifest = None
    for member in tar:
        check_member(member)
        if member.isdir():
            continue
        name = PurePosixPath(member.name).as_posix()
        if name in hashes or (name == MANIFEST and manifest is not None):
            raise Exception(f"The same file is in the bundle twice: {name}")
        content = tar.extractfile(member)
        if name == MANIFEST:
            manifest = content.read().decode("utf-8")
            continue
        sha256 = hashlib.sha256()
        for chunk in iter(lambda: content.read(65536), b""):
            sha256.update(chunk)
        hashes[name] = sha256.hexdigest()
    if manifest is None:
        raise ValueError("Manifest file missing from bundle.")
    return hashes, manifest


def verify_manifest(found: Dict[str, str], manifest: str) -> bool:
    expected = {}
    for line in manifest.split("\n"):
        digest, separator, path = line.rstrip("\r").partition("  ")
        if not separator:
            continue
        # Earlier versions listed files with backslashes when the bundle was made on Windows.
        if path not in found and path.replace("\\", "/") in found:
            path = path.replace("\\", "/")
        expected[path] = digest

    # Strict: every file has to be on the list, and everything on the list has to be there.
    for path in sorted(found):
        if path not in expected:
            raise ValueError(f"Unexpected file in bundle: {path}")
        if found[path] != expected[path]:
            raise ValueError(f"Hash mismatch for {path}: expected {expected[path]}, got {found[path]}")
    for path in sorted(expected):
        if path not in found:
            raise ValueError(f"Missing file declared in manifest: {path}")

    logging.info(f"Manifest verified: {len(expected)} files ok.")
    return True


def verify_bundle(
    bundle_path: Path,
    sig_path: Optional[Path],
    cert_path: Optional[Path],
    identity: Optional[str],
    issuer: Optional[str]
) -> Dict[str, Any]:
    
    result = {
        "bundle_path": str(bundle_path),
        "signature_verified": None,
        "manifest_verified": False,
        "strict": True,
        "error": None
    }

    if not bundle_path.exists():
        # Let's return error dict instead of fail() so CLI can handle format
        # But wait, fail() exits 1. 
        # If we return dict, CLI needs to inspect and exit.
        result["error"] = f"Bundle not found: {bundle_path}"
        return result

    # Sig verify
    if sig_path and cert_path:
        try:
            verify_cosign(bundle_path, sig_path, cert_path, identity, issuer)
            result["signature_verified"] = True
        except RuntimeError as e:
             # verify_cosign raises RuntimeError on failure
             result["signature_verified"] = False
             result["error"] = str(e)
             return result
             
    elif sig_path or cert_path:
        result["error"] = "Both --sig and --cert must be provided for verification."
        return result
        
    try:
        with tarfile.open(bundle_path, "r:gz") as tar:
            found, manifest = read_bundle(tar)
        verify_manifest(found, manifest)
        result["manifest_verified"] = True
    except ValueError as e:
        result["error"] = str(e)
    except Exception as e:
        result["error"] = f"Failed to extract bundle: {e}"

    # Say so when there was a signature to check and nobody asked for it.
    if not sig_path and Path(f"{bundle_path}.sig").exists():
        result["signature_note"] = f"There is a signature next to this bundle that was not checked. Add --sig {bundle_path.name}.sig --cert {bundle_path.name}.crt"

    return result
