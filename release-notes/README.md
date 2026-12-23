# Release notes

One file per version: `release-notes/<version>.md`, for example `5.3.6.md`
for the tag `v5.3.6`. It is the text of the GitHub release, as it is.

The release workflow ([`build.yml`](../.github/workflows/build.yml)) needs
`release-notes/<version>.md` **before the tag is pushed**: add it in the
same pull request that bumps `sourceFiles/version.py`. A tag whose notes are
missing or empty fails at once, before anything is built or released.

The files of older versions stay as the history of what each release said.
