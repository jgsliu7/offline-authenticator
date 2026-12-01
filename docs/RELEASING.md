# Releasing a version

One maintainer, one page. Nothing here needs a special tool.

## 1. Prepare

1. Raise the version in `extension/manifest.json` and in `package.json`; they must be equal. Follow
   [Semantic Versioning](https://semver.org): a new feature or a change in behaviour is at least a
   minor version, a fix is a patch.
2. Add a section for the version to `CHANGELOG.md`, in the format of
   [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and give it the date.
3. Make sure `npm run lint`, `npm test` and `npm run build` pass on your machine.

## 2. Tag and let CI build

```sh
git tag -a v2.1.0 -m "Offline Authenticator 2.1.0"
git push origin v2.1.0
```

Pushing a tag that starts with `v` makes the workflow in `.github/workflows/ci.yml` run the whole
suite again and then publish a release with two files:

- `offline-authenticator-<version>.zip`: the package for the Chrome Web Store
- `offline-authenticator-<version>.zip.sha256`: its checksum

The release job refuses a tag that does not match the version in `manifest.json`. The package is
built from the tag, with the same files as a local `npm run build`, down to the byte: the build
sets fixed timestamps and a fixed order. Compare the checksum of the released file with one you
build yourself if you want to be sure.

## 3. Submit to the Chrome Web Store

Follow [STORE_LISTING.md](STORE_LISTING.md). In short: download the zip from the release, upload it
in the Developer Dashboard, check the listed fields against the document, submit. After the review,
put the store link into both READMEs.

## 4. If something is wrong with a release

Fix it forward: a new patch version, a new section in the changelog that says what was wrong, a new
tag. Tags are not moved and releases are not rewritten; the changelog is the record.
