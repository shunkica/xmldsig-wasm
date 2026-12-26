# Contributing

```sh
npm ci
npm run format
npm run lint
npm run typecheck
npm test
```

The tests are in directories by what they test: a rule of a specification (`test/spec`), what the library offers (`features`), how it reports
wrong use and invalid signatures (`failures`), attacks (`security`), memory and limits (`performance`), bugs that were fixed
(`regression`), modules that aren't exported (`internals`), what only the browser entry does (`browser`), and signatures by other
implementations (`interop`). What several of them use is in `test/support`.

Some of the tests in `test/interop` run other programs, and are skipped if those aren't installed. The first lines of each file say what it
needs.

`npm run test:browser` builds the package and tests the browser entry in Chromium, Firefox and WebKit. That needs
`npx playwright install --with-deps` once.

The WebAssembly module is checked in. [wasm/build.sh](wasm/build.sh) rebuilds it from the source of libxml2, and lists what
it needs.

The tests have to run every line and branch. `npm run coverage` checks that for `src`, and `npm run coverage:wasm` for `wasm/parser.c` and
`wasm/c14n.c`, which needs the same as `wasm/build.sh`. What can't reasonably be tested, such as running out of memory, is left out with a comment
that says why: `/* node:coverage ignore next */` in TypeScript, or `ignore next 3` for three lines, and `LCOV_EXCL_START` and `LCOV_EXCL_STOP`,
or `LCOV_EXCL_LINE`, in C.

Commits have to be [signed](https://docs.github.com/en/authentication/managing-commit-signature-verification), also those in a pull request. GitHub
enforces that for `main` and the release tags with [.github/rulesets](.github/rulesets), which have to be imported again in its settings after a
change.

To release a version, run `npm version` with `patch`, `minor` or `major` on `main`, and then `git push --follow-tags`.
[release.yml](.github/workflows/release.yml) runs all tests for the tag and publishes it to npm with provenance. For a release candidate, use
`npm version preminor --preid rc`, and `npm version prerelease` for the next one. Those are published with the tag `next`.

Please report vulnerabilities as [SECURITY.md](SECURITY.md) describes, not in a public issue.
