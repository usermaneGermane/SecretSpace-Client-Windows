"""What the release workflow (.github/workflows/build.yml) relies on in the
repo, checked on every pull request instead of only when a tag is pushed."""

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import build                                                   # noqa: E402

PROJECT = build.project_dir()
WORKFLOWS = os.path.join(PROJECT, ".github", "workflows")


def read(*parts):
    with open(os.path.join(PROJECT, *parts), encoding="utf-8") as f:
        return f.read()


def test_the_version_has_its_release_notes():
    # A tag v<version> publishes release-notes/<version>.md as the release's
    # text; the pull request that bumps version.py has to add it.
    version = build.app_version(PROJECT)
    notes = read("release-notes", f"{version}.md")
    assert notes.strip(), f"release-notes/{version}.md is empty"


def test_the_release_waits_for_every_test_job_of_main():
    # The names the release job waits for are tests.yml's jobs: renaming a
    # job or changing the Python matrix there must change them too.
    release = read(".github", "workflows", "build.yml")
    tests = read(".github", "workflows", "tests.yml")
    [required] = re.findall(r"^\s*required=\((.*)\)$", release, re.M)
    names = re.findall(r'"([^"]+)"', required)
    [matrix] = re.findall(r"python-version: \[(.*)\]", tests)
    pythons = re.findall(r'"([^"]+)"', matrix)
    assert names == (["installer"] + [f"pytest ({p})" for p in pythons]
                     + ["smoke"])
    assert re.search(r"^  smoke:$", tests, re.M)
    assert re.search(r"^  pytest:$", tests, re.M)
    assert re.search(r"^  installer:$", release, re.M)


# --- nothing unseen gets into a release (SEC-87) -------------------------------
def test_every_action_is_pinned_by_its_commit():
    for name in os.listdir(WORKFLOWS):
        for used in re.findall(r"uses:\s*(.*)", read(".github", "workflows",
                                                     name)):
            assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+",
                                used), f"{name}: {used}"


def _locked(name):
    """{package: version} of a lock file; every line must carry a hash."""
    text = read(name).replace("\\\n", " ")
    lines = [x for x in text.splitlines() if x and not x.startswith("#")]
    assert "--require-hashes" in lines
    out = {}
    for line in lines:
        if line.startswith("--"):
            continue
        spec, *hashes = line.split()
        assert hashes and all(re.fullmatch(r"--hash=sha256:[0-9a-f]{64}", h)
                              for h in hashes), spec
        package, version = spec.split("==")
        out[package.lower()] = version
    return out


def test_the_build_installs_locked_versions_only():
    libs = _locked("requirements-build.txt")
    assert {"cffi", "cryptography", "customtkinter", "darkdetect",
            "packaging", "pillow", "pycparser", "pyperclip", "setuptools",
            "wheel"} == set(libs)
    assert set(_locked("requirements-nuitka.txt")) == {"nuitka"}
    installs = re.findall(r"pip install (.*)", read(".github", "workflows",
                                                    "build.yml"))
    assert installs == ["-r requirements-build.txt",
                        "--no-build-isolation -r requirements-nuitka.txt"]


def test_the_lock_is_what_the_source_asks_for():
    libs = _locked("requirements-build.txt")
    for line in read("requirements.txt").splitlines():
        found = re.match(r"([\w-]+)>=([\d.]+)", line)
        if found:
            have, least = ([int(n) for n in v.split(".")] for v in
                           (libs[found[1].lower()], found[2]))
            assert have >= least, line
