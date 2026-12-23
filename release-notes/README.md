# Release notes

One file per version: `release-notes/<version>.md`, for example `5.3.6.md`
for the tag `v5.3.6`. It is the text of the GitHub release, as it is.

The release workflow ([`build.yml`](../.github/workflows/build.yml)) needs
`release-notes/<version>.md`: add it in the same pull request that bumps
`sourceFiles/version.py`, because merging that pull request tags and releases
the version ([`auto-tag.yml`](../.github/workflows/auto-tag.yml)). A version
whose notes are missing or empty is not tagged.

The files of older versions stay as the history of what each release said.
