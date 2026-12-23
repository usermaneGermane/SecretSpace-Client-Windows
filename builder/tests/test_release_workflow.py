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
