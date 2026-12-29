# Releasing

With everything committed on `main`:

```sh
npm version patch
git push --follow-tags
```

Use `minor` instead of `patch` for new features or changes that break something. `npm version` runs no tests itself. It changes the version, commits it and makes the tag.

The tag starts the [Release](../.github/workflows/release.yml) workflow. It runs every test on Windows, macOS and Linux, and publishes to npm only if they all pass. GitHub sometimes has no Mac free and gives up after 15 minutes. The run then [starts again by itself](../.github/workflows/retry.yml), so a release can take a while. Apple silicon is tested [separately](../.github/workflows/mac.yml) and does not hold up a release. A version number can never be used twice, so a mistake needs a new version.

A push to `main` runs the tests on Windows and Linux only. A failure there is marked on the job, but the run stays green so that nobody is emailed. Look at the jobs of the last run before you tag a release.

## How npm knows it is us

npm trusts `release.yml` in this repository, so no token is saved anywhere. This was set up once with:

```sh
npm trust github @caplanmaor/delicti --file release.yml --repo caplanmaor/Delicti --allow-publish
```

It has to be done again if the repository or that file is renamed. A new setup expires unless something is published with it within two days.
