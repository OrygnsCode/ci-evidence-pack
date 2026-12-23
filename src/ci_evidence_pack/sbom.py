import datetime
import json
import os
import re
import shutil
from pathlib import Path

from .util import run_command, logging, get_source_date_epoch, stable_json_write


def make_reproducible(path: Path) -> None:
    """
    SBOM tools stamp every run with a random serial number, the current time and
    random internal ids. When SOURCE_DATE_EPOCH is set the caller wants the same
    input to give the same bytes, so the serial number goes, the time becomes the
    one they gave, and the ids are numbered in the order they appear.
    """
    if "SOURCE_DATE_EPOCH" not in os.environ or not path.exists():
        return
    data = json.loads(path.read_text(encoding="utf-8"))
    seen: dict = {}
    in_order = json.dumps(data.get("components", [])) + json.dumps(data)
    for ref in re.findall(r"BomRef\.\d+\.\d+", in_order):
        seen.setdefault(ref, f"BomRef.{len(seen) + 1}")
    data = json.loads(re.sub(r"BomRef\.\d+\.\d+", lambda m: seen[m.group()], json.dumps(data)))
    if isinstance(data.get("dependencies"), list):
        for entry in data["dependencies"]:
            if "dependsOn" in entry:
                entry["dependsOn"].sort()
        data["dependencies"].sort(key=lambda entry: entry.get("ref", ""))
    data.pop("serialNumber", None)
    if isinstance(data.get("metadata"), dict):
        when = datetime.datetime.fromtimestamp(get_source_date_epoch(), datetime.timezone.utc)
        data["metadata"]["timestamp"] = when.strftime("%Y-%m-%dT%H:%M:%SZ")
    stable_json_write(path, data)

def generate_sbom(output_path: Path, format_preference: str = "auto") -> None:
    """
    Generates SBOM based on preference: auto, cyclonedx, syft, none.
    """
    if format_preference == "none":
        return

    tool = None
    
    # Resolution logic
    if format_preference == "auto":
        if shutil.which("cyclonedx-py"):
            tool = "cyclonedx-py"
        elif shutil.which("syft"):
            tool = "syft"
    elif format_preference == "cyclonedx":
         if shutil.which("cyclonedx-py"):
            tool = "cyclonedx-py"
    elif format_preference == "syft":
        if shutil.which("syft"):
            tool = "syft"

    if not tool:
        if format_preference != "auto":
            logging.warning(f"Requested SBOM tool '{format_preference}' not found.")
        return

    logging.info(f"Generating SBOM using {tool}...")
    
    try:
        if tool == "cyclonedx-py":
            # Command: cyclonedx-py environment --output-format json --output-file <path>
            # We assume modern cyclonedx-bom cli
            cmd = [
                "cyclonedx-py", 
                "environment", 
                "--output-format", "json", 
                "--output-file", str(output_path)
            ]
            run_command(cmd)
            
        elif tool == "syft":
            # We enforce cyclonedx-json format for consistency if possible, 
            # unless we decide syft-json is better.
            # But the user Requirement 6 says: "if syft: sbom/sbom.syft.json".
            # The Pack logic handles the FILENAME. 
            # Here we just output to the path provided.
            # We will use cyclonedx-json for syft as well to keep the content standard,
            # unless "sbom.syft.json" implies Syft's native format.
            # Given "prefer CycloneDX if feasible", we stick to CDX format.
            cmd = ["syft", ".", "-o", "cyclonedx-json", "--file", str(output_path)]
            run_command(cmd)

        make_reproducible(output_path)

    except Exception as e:
        logging.warning(f"SBOM generation failed: {e}")
