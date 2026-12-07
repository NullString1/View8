import json
import os
import shutil
import subprocess
import sys
from typing import Optional

from Parser.sfi_file_parser import parse_file


def find_d8_binary(d8_path: Optional[str] = None, d8_dir: Optional[str] = None) -> Optional[str]:
    """Find a usable d8 binary from arguments, environment variables, or PATH."""
    if d8_path and os.path.isfile(d8_path):
        return d8_path

    env_d8 = os.environ.get("JSC_D8") or os.environ.get("D8_PATH") or os.environ.get("JSC_EDIT_D8")
    if env_d8 and os.path.isfile(env_d8):
        return env_d8

    # Search explicit directory candidates
    search_dirs = []
    if d8_dir and os.path.isdir(d8_dir):
        search_dirs.append(d8_dir)
    env_d8_dir = os.environ.get("JSC_EDIT_D8_DIR")
    if env_d8_dir and os.path.isdir(env_d8_dir):
        search_dirs.append(env_d8_dir)

    for sdir in search_dirs:
        if os.path.isdir(sdir):
            for entry in sorted(os.listdir(sdir), reverse=True):
                full = os.path.join(sdir, entry)
                if os.path.isfile(full) and os.access(full, os.X_OK) and ("d8" in entry):
                    return full

    which_d8 = shutil.which("d8")
    if which_d8:
        return which_d8

    return None


def run_disassembler_binary(binary_path: str, file_name: str, out_file_name: str):
    if not os.path.isfile(binary_path):
        raise FileNotFoundError(
            f"The binary '{binary_path}' does not exist. "
            "Specify a disassembler or d8 path with --d8 or --path (-p)."
        )

    real_bin = os.path.realpath(os.path.abspath(binary_path))
    bin_home = os.path.dirname(real_bin)
    bin_name = os.path.basename(real_bin).lower()

    with open(out_file_name, 'w', encoding="utf-8", errors="replace") as outfile:
        # If it is a d8 binary, run loadjsc with safely JSON-escaped path
        if "d8" in bin_name:
            abs_input = os.path.abspath(file_name)
            cmd = [real_bin, "-e", f"loadjsc({json.dumps(abs_input)})"]
            result = subprocess.run(
                cmd,
                cwd=bin_home,
                stdout=outfile,
                stderr=subprocess.PIPE,
                text=True,
                timeout=60,
            )
        else:
            cmd = [real_bin, file_name]
            result = subprocess.run(
                cmd,
                cwd=bin_home,
                stdout=outfile,
                stderr=subprocess.PIPE,
                text=True,
                timeout=60,
            )

        if result.returncode != 0:
            err = (result.stderr or "").strip()
            raise RuntimeError(
                f"Binary execution failed with status code {result.returncode}." + (f" Stderr: {err}" if err else "")
            )

        if result.stderr:
            sys.stderr.write(f"[!] Disassembler stderr: {result.stderr.strip()}\n")


def parse_v8cache_file(
    file_name: str,
    out_name: str,
    view8_dir: str,
    binary_path: Optional[str] = None,
    d8_dir: Optional[str] = None,
):
    detected_version = None
    if not binary_path:
        # Try finding d8 or disassembler binary
        binary_path = find_d8_binary(d8_dir=d8_dir)
        if not binary_path:
            # Use built-in pure-Python .jsc header detection to look for a
            # version-matched disassembler in Bin/ (if present).
            bin_dir = os.path.join(view8_dir, 'Bin')
            try:
                from Parser.header import detect_version
                info = detect_version(file_name)
                if info.v8_version and info.v8_version != "unknown":
                    detected_version = info.v8_version
            except Exception:
                pass

            if os.path.isdir(bin_dir):
                if detected_version:
                    for candidate_name in (f"{detected_version}.exe", detected_version, f"d8-{detected_version}"):
                        candidate = os.path.join(bin_dir, candidate_name)
                        if os.path.isfile(candidate):
                            binary_path = candidate
                            break
                if not binary_path:
                    for f in os.listdir(bin_dir):
                        if f.lower().startswith("versiondetector"):
                            continue
                        candidate = os.path.join(bin_dir, f)
                        if os.path.isfile(candidate) and (candidate.endswith('.exe') or os.access(candidate, os.X_OK)):
                            binary_path = candidate
                            break

    if not binary_path:
        ver_hint = f" (detected V8 {detected_version})" if detected_version else ""
        raise FileNotFoundError(
            f"No disassembler or d8 binary found{ver_hint}. "
            "Please specify --d8 <path>, --d8-dir <dir>, or --path <path>."
        )

    print(f"Executing disassembler binary: {binary_path}.")
    run_disassembler_binary(binary_path, file_name, out_name)
    print(f"Disassembly completed successfully.")
    return binary_path


def parse_disassembled_file(out_name: str, jobs: Optional[int] = None):
    print(f"Parsing disassembled file.")
    all_func = parse_file(out_name, jobs=jobs)
    print(f"Parsing completed successfully ({len(all_func)} functions found).")
    return all_func


def parse_disassembled_text(text: str):
    return parse_file(text)
