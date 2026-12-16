#!/usr/bin/env python3
"""Measure one benign coroutine with GCC and Clang on Linux x86-64."""

import argparse
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import shlex
import subprocess
import sys
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parent
COMMON = ["-std=c++20", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-fPIE", "-fno-lto"]
PROFILES = {
    "baseline": ["-fcf-protection=none", "-fno-stack-protector"],
    "instrumented": ["-fcf-protection=full", "-fstack-protector-strong"],
}
CASES = [(0, 7, None), (1, 7, None), (17, 7, None), (17, 41, None),
         (17, 7, 3), (17, 7, 0)]


def host_run(command):
    return subprocess.run(command, text=True, capture_output=True, check=True).stdout.strip()


class Runner:
    def __init__(self, args, build):
        self.container = None
        self.image = None
        self.build = build
        self.commands = []
        if args.docker_image:
            self.image = json.loads(host_run(["docker", "image", "inspect", args.docker_image]))[0]
            # Pin the local image ID and override the artifact's ASLR-changing entrypoint.
            command = [
                "docker", "run", "--detach", "--rm", "--network", "none",
                "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--tmpfs", "/tmp:rw,nosuid,nodev", "--user", f"{os.getuid()}:{os.getgid()}",
                "--volume", f"{ROOT}:/src:ro", "--volume", f"{build}:/build:rw",
                "--workdir", "/src", "--entrypoint", "/bin/sleep", self.image["Id"], "infinity",
            ]
            self.container = host_run(command)

    def translate(self, argument):
        value = str(argument)
        if self.container:
            for prefix, target in ((str(self.build), "/build"), (str(ROOT), "/src")):
                if value == prefix or value.startswith(prefix + "/"):
                    return target + value[len(prefix):]
        return value

    def run(self, arguments, stdin=""):
        command = [self.translate(argument) for argument in arguments]
        actual = (["docker", "exec", "-i", self.container, "env", "LC_ALL=C"]
                  if self.container else []) + command
        result = subprocess.run(actual, input=stdin, text=True, capture_output=True,
                                env={**os.environ, "LC_ALL": "C"}, cwd=ROOT)
        self.commands.append({"argv": command, "returncode": result.returncode,
                              "stdout": result.stdout, "stderr": result.stderr})
        if result.returncode:
            raise RuntimeError(f"command failed: {shlex.join(command)}\n{result.stdout}{result.stderr}")
        return result.stdout

    def close(self):
        if self.container:
            subprocess.run(["docker", "stop", "--time", "1", self.container],
                           capture_output=True, check=True)


def source_hashes():
    return {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
            for name in ("coroutine.hpp", "coroutine.cpp", "driver.cpp", "run.py")}


def function_metrics(nm_output, assembly):
    functions = []
    for line in nm_output.splitlines():
        match = re.match(r"^([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+([tTwW])\s+(.+)$", line)
        if match and match[4].startswith("benign_counter("):
            functions.append({"name": match[4], "bytes": int(match[2], 16)})
    if len(functions) < 2:
        raise RuntimeError("expected an out-of-line coroutine factory and generated helpers")

    blocks = {}
    current = None
    for line in assembly.splitlines():
        match = re.match(r"^[0-9a-fA-F]+ <(.+)>:$", line)
        if match:
            current = match[1]
            blocks[current] = []
        elif current is not None:
            blocks[current].append(line)
    for function in functions:
        if function["name"] not in blocks:
            raise RuntimeError(f"missing disassembly for {function['name']}")
        block = "\n".join(blocks[function["name"]])
        function["endbr64"] = len(re.findall(r"\bendbr64\b", block))
        function["stack_chk_fail_refs"] = len(re.findall(r"\b__stack_chk_fail\b", block))
    return functions


def code_sections(output):
    lines = output.splitlines()
    sections = {}
    for index, line in enumerate(lines[:-1]):
        match = re.match(r"^\s*\d+\s+(\S+)\s+([0-9a-fA-F]+)\s", line)
        if match and "CODE" in lines[index + 1]:
            sections[match[1]] = int(match[2], 16)
    if not sections:
        raise RuntimeError("no executable sections found")
    return sections


def measure(runner, compiler, label, optimization, profile, build, evidence):
    name = f"{label}-{optimization}-{profile}"
    directory = build / name
    directory.mkdir(exist_ok=True)
    raw = evidence / name
    raw.mkdir(parents=True, exist_ok=True)
    flags = COMMON + [f"-{optimization}"] + PROFILES[profile]
    for stem in ("coroutine", "driver"):
        runner.run([compiler, *flags, "-c", ROOT / f"{stem}.cpp", "-o", directory / f"{stem}.o"])
    executable = directory / "counter"
    runner.run([compiler, *flags, "-pie", directory / "coroutine.o", directory / "driver.o",
                "-o", executable])

    trials = []
    for count, seed, limit in CASES:
        argv = [executable, str(count), str(seed)] + ([] if limit is None else [str(limit)])
        result = json.loads(runner.run(argv))
        expected_count = count if limit is None else min(count, limit)
        expected_sum = expected_count * seed + expected_count * (expected_count - 1) // 2
        if (result["yielded"] != expected_count or result["checksum"] != expected_sum
                or result["complete"] != (limit is None or limit > count)
                or result["allocations"] != 1 or result["deallocations"] != 1
                or result["frame_bytes"] <= 0):
            raise RuntimeError(f"incorrect coroutine behavior: {name}: {result}")
        trials.append({"count": count, "seed": seed, "consume_limit": limit, **result})
    frames = {trial["frame_bytes"] for trial in trials}
    if len(frames) != 1:
        raise RuntimeError(f"variable frame allocation sizes: {name}: {frames}")

    commands = {
        "symbols.txt": ["nm", "-S", "-C", "--defined-only", directory / "coroutine.o"],
        "disassembly.txt": ["objdump", "-drwC", "-Mintel", directory / "coroutine.o"],
        "sections.txt": ["objdump", "-h", directory / "coroutine.o"],
        "object-notes.txt": ["readelf", "-n", directory / "coroutine.o"],
        "executable-notes.txt": ["readelf", "-n", executable],
        "executable-sections.txt": ["size", "-A", "-d", executable],
        "libraries.txt": ["ldd", executable],
        "macros.txt": [compiler, *flags, "-dM", "-E", "-x", "c++", "-"],
    }
    outputs = {}
    for filename, command in commands.items():
        outputs[filename] = runner.run(command, '#include "coroutine.hpp"\n' if filename == "macros.txt" else "")
        (raw / filename).write_text(outputs[filename])
    (raw / "trials.json").write_text(json.dumps(trials, indent=2) + "\n")
    functions = function_metrics(outputs["symbols.txt"], outputs["disassembly.txt"])
    sections = code_sections(outputs["sections.txt"])
    macros = dict(re.findall(r"^#define (\w+) (.+)$", outputs["macros.txt"], re.MULTILINE))
    endbr = sum(function["endbr64"] for function in functions)
    checks = sum(function["stack_chk_fail_refs"] for function in functions)
    if profile == "baseline" and (endbr or checks):
        raise RuntimeError("explicit baseline unexpectedly contains measured instrumentation")
    if profile == "instrumented" and (endbr == 0 or macros.get("__CET__") != "3"):
        raise RuntimeError("CET emission was not observed for the instrumented profile")
    return {
        "configuration": name, "compiler": label, "optimization": optimization, "profile": profile,
        "flags": flags, "frame_bytes": frames.pop(),
        "coroutine_function_bytes": sum(function["bytes"] for function in functions),
        "translation_unit_code_bytes": sum(sections.values()), "code_sections": sections,
        "endbr64": endbr, "stack_chk_fail_refs": checks, "functions": functions,
        "object_cet_properties": [feature for feature in ("IBT", "SHSTK")
                                  if re.search(r"\b" + feature + r"\b", outputs["object-notes.txt"])],
        "executable_cet_properties": [feature for feature in ("IBT", "SHSTK")
                                      if re.search(r"\b" + feature + r"\b", outputs["executable-notes.txt"])],
        "macros": {key: macros.get(key) for key in
                   ("__GLIBCXX__", "_GLIBCXX_RELEASE", "__CET__", "__SSP_STRONG__")},
        "trials": trials, "evidence": f"evidence/{name}",
    }


def write_tables(rows, destination, metadata):
    lines = ["# Measured compiler comparison", "",
             f"Run (UTC): {metadata['timestamp_utc']}", "",
             f"- GCC: `{metadata['compilers']['GCC']['version'].splitlines()[0]}`",
             f"- Clang: `{metadata['compilers']['Clang']['version'].splitlines()[0]}`", "",
             "All sizes are bytes. Function bytes sum only the coroutine factory and its generated helpers,",
             "including cold clones. TU code includes all executable sections in `coroutine.o`, including",
             "inline/header helpers and padding. Instrumentation counts cover the selected coroutine functions.", ""]
    for profile in PROFILES:
        lines += [f"## {profile.capitalize()}", "", f"Flags: `{' '.join(PROFILES[profile])}`", "",
                  "| Configuration | Frame allocation | Coroutine function bytes | TU code bytes | ENDBR64 | Stack-check failure refs |",
                  "| --- | ---: | ---: | ---: | ---: | ---: |"]
        for row in rows:
            if row["profile"] == profile:
                lines.append(f"| {row['compiler']} `-{row['optimization']}` | {row['frame_bytes']} | "
                             f"{row['coroutine_function_bytes']} | {row['translation_unit_code_bytes']} | "
                             f"{row['endbr64']} | {row['stack_chk_fail_refs']} |")
        lines.append("")
    baseline = {row["compiler"]: {} for row in rows}
    for row in rows:
        if row["profile"] == "baseline":
            baseline[row["compiler"]][row["optimization"]] = row
    gcc0, gcc2 = baseline["GCC"]["O0"], baseline["GCC"]["O2"]
    clang0, clang2 = baseline["Clang"]["O0"], baseline["Clang"]["O2"]
    lines += ["## Findings for this workload", "",
              f"- Baseline frame requests: GCC {gcc0['frame_bytes']} bytes at `-O0` and {gcc2['frame_bytes']} at `-O2`; "
              f"Clang {clang0['frame_bytes']} and {clang2['frame_bytes']} bytes, respectively.",
              f"- Baseline coroutine function bytes fall from {gcc0['coroutine_function_bytes']} to "
              f"{gcc2['coroutine_function_bytes']} for GCC "
              f"({100 * (1 - gcc2['coroutine_function_bytes'] / gcc0['coroutine_function_bytes']):.1f}% smaller), "
              f"and from {clang0['coroutine_function_bytes']} to {clang2['coroutine_function_bytes']} for Clang "
              f"({100 * (1 - clang2['coroutine_function_bytes'] / clang0['coroutine_function_bytes']):.1f}% smaller).",
              "- The instrumented rows show emitted landing instructions and stack-check failure references. "
              "Counts are per instruction/reference, not per protected function; one function may contain several.",
              "", "### Generated functions in the baseline builds", "",
              "| Configuration | Function | Bytes |", "| --- | --- | ---: |"]
    for row in rows:
        if row["profile"] == "baseline":
            for function in row["functions"]:
                name = function["name"]
                role = ("factory" if "[clone" not in name else
                        " / ".join(re.findall(r"\[clone \.(\w+)\]", name)))
                lines.append(f"| {row['compiler']} `-{row['optimization']}` | {role} | {function['bytes']} |")
    lines += ["", "The symbol dumps show GCC's factory, actor, and destroy functions; at `-O2` the actor also has",
              "a cold clone. Clang emits factory, resume, destroy, and cleanup functions at `-O0`, with the",
              "separate cleanup function absent at `-O2`. The retained disassembly shows the corresponding",
              "lowered state machines. These symbol roles describe these compiler builds, not a portable ABI.", ""]
    lines += ["## Interpretation limits", "",
              "The allocation request is observed through `promise_type::operator new`; it excludes allocator",
              "metadata and is not a stack-frame size or a portable coroutine ABI. Separate translation units",
              "and disabled LTO keep creation and lifetime management separate. All builds must execute exactly",
              "one observed allocation and deallocation per trial; an elided allocation fails the experiment.", "",
              f"All {len(rows) * len(CASES)} trials passed value, checksum, completion, allocation, and cleanup checks.",
              "Trials include empty and single-value generators, repeated suspension, two seeds, and destruction",
              "before completion (including destruction without resumption). These are correctness checks, not timing trials.", "",
              "ENDBR64 instructions and object GNU property notes show emitted CET-related instrumentation.",
              "They do not establish active IBT or shadow-stack enforcement. Inspect both object and executable",
              "notes in the evidence directory; linking startup objects can change the final properties.",
              "A stack-check failure reference indicates an emitted stack-canary failure path in a selected",
              "function; its absence does not measure heap-frame integrity. Clang's CFI sanitizer is not enabled.", "",
              "This is an independent code-generation experiment on one benign program and one toolchain environment.",
              "It does not test exploitation, establish a defense bypass, or vary the attacker threat model.", ""]
    (destination / "table.md").write_text("\n".join(lines))

    fields = ["compiler", "optimization", "profile", "frame_bytes", "coroutine_function_bytes",
              "translation_unit_code_bytes", "endbr64", "stack_chk_fail_refs"]
    stream = io.StringIO()
    writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows)
    (destination / "metrics.csv").write_text(stream.getvalue())

    endrow = chr(92) * 2
    tex = ["% Generated by run.py; requires booktabs.", r"\begin{table}[ht]", r"\centering",
           r"\caption{Benign coroutine code generation. Sizes are bytes; ENDBR64 and stack-check references are static emission counts, not runtime enforcement.}",
           r"\label{tab:compiler-comparison}", r"\small", r"\begin{tabular}{lllrrrrr}", r"\toprule",
           "Compiler & Opt. & Profile & Frame & Functions & TU code & ENDBR & SSP refs " + endrow, r"\midrule"]
    for row in rows:
        tex.append(f"{row['compiler']} & -{row['optimization']} & {row['profile']} & {row['frame_bytes']} & "
                   f"{row['coroutine_function_bytes']} & {row['translation_unit_code_bytes']} & "
                   f"{row['endbr64']} & {row['stack_chk_fail_refs']} " + endrow)
    tex += [r"\bottomrule", r"\end{tabular}", r"\end{table}", ""]
    (destination / "table.tex").write_text("\n".join(tex))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--docker-image", help="Use both compilers from this already-installed image; bypass its entrypoint")
    parser.add_argument("--gcc", default="g++")
    parser.add_argument("--clang", default="clang++")
    parser.add_argument("--output", type=Path, default=ROOT / "results")
    args = parser.parse_args()
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        parser.error("this experiment currently measures Linux x86-64 ELF code")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    build = ROOT / "build"
    build.mkdir(exist_ok=True)
    runner = Runner(args, build)
    try:
        metadata = {"timestamp_utc": datetime.now(timezone.utc).isoformat(),
                    "host": platform.platform(), "python": sys.version,
                    "source_sha256": source_hashes(), "common_flags": COMMON,
                    "profiles": PROFILES, "compilers": {},
                    "invocation": shlex.join(["python3", "run.py", *sys.argv[1:]])}
        if runner.image:
            metadata["docker"] = {"image_requested": args.docker_image, "image_id": runner.image["Id"],
                                  "repo_digests": runner.image.get("RepoDigests", []),
                                  "entrypoint_override": "/bin/sleep", "network": "none"}
        metadata["environment"] = {}
        for name, command in {"os": ["cat", "/etc/os-release"], "architecture": ["uname", "-m"],
                              "binutils": ["objdump", "--version"], "linker": ["ld", "--version"],
                              "glibc": ["ldd", "--version"]}.items():
            metadata["environment"][name] = runner.run(command)
        rows = []
        for label, compiler in (("GCC", args.gcc), ("Clang", args.clang)):
            library = runner.run([compiler, "-print-file-name=libstdc++.so"]).strip()
            metadata["compilers"][label] = {
                "command": compiler, "version": runner.run([compiler, "--version"]),
                "target": runner.run([compiler, "-dumpmachine"]).strip(),
                "libstdcxx": library, "libstdcxx_sha256": runner.run(["sha256sum", library]).split()[0],
            }
            runner.run([compiler, "-v", "-E", "-x", "c++", "-"])
            for profile in PROFILES:
                for optimization in ("O0", "O2"):
                    row = measure(runner, compiler, label, optimization, profile, build, output / "evidence")
                    rows.append(row)
                    print(f"{row['configuration']}: frame={row['frame_bytes']} "
                          f"functions={row['coroutine_function_bytes']} "
                          f"ENDBR64={row['endbr64']} stack-check-refs={row['stack_chk_fail_refs']}", flush=True)
        metadata["same_libstdcxx"] = (metadata["compilers"]["GCC"]["libstdcxx_sha256"]
                                      == metadata["compilers"]["Clang"]["libstdcxx_sha256"])
        metadata["same_header_version"] = len({(row["macros"]["__GLIBCXX__"], row["macros"]["_GLIBCXX_RELEASE"])
                                              for row in rows}) == 1
        (output / "metrics.json").write_text(json.dumps({"metadata": metadata, "measurements": rows}, indent=2) + "\n")
        write_tables(rows, output, metadata)
        print(f"Saved {len(rows)} builds and {len(rows) * len(CASES)} passing correctness trials to {output}")
    finally:
        (output / "commands.json").write_text(json.dumps(runner.commands, indent=2) + "\n")
        runner.close()


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
