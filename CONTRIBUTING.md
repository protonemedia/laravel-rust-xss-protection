# Contributing

Contributions are **welcome** and will be fully **credited**.

Please read and understand the contribution guide before creating an issue or pull request.

## Etiquette

This project is open source, and as such, the maintainers give their free time to build and maintain the source code
held within. They make the code freely available in the hope that it will be of use to other developers. It would be
extremely unfair for them to suffer abuse or anger for their hard work.

Please be considerate towards maintainers when raising issues or presenting pull requests. Let's show the
world that developers are civilized and selfless people.

It's the duty of the maintainer to ensure that all submissions to the project are of sufficient
quality to benefit the project. Many developers have different skillsets, strengths, and weaknesses. Respect the maintainer's decision, and do not be upset or abusive if your submission is not used.

## Viability

Before requesting or submitting a new feature, consider whether it might be useful to others. Open
source projects are used by many developers, who may have entirely different needs to your own. Think about
whether or not your feature is likely to be used by other users of the project.

## Procedure

Before filing an issue:

- Attempt to replicate the problem, to ensure that it wasn't a coincidental incident.
- Check to make sure your feature suggestion isn't already present within the project.
- Check the pull requests tab to ensure that the bug doesn't have a fix in progress.
- Check the pull requests tab to ensure that the feature isn't already in progress.

Before submitting a pull request:

- Check the codebase to ensure that your feature doesn't already exist.
- Check the pull requests to ensure that another person hasn't already submitted the feature or fix.

## Requirements

The CI workflow runs the following checks. Run them locally before you open a pull request:

```sh
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --all-features
cargo test --locked --all-features --no-fail-fast
```

- **Add tests!** - Your patch won't be accepted if it doesn't have tests.

- **Document every public item** - The `missing_docs` lint requires a doc comment on every public item, and every public type implements `Debug`. Keep secrets, such as password fields, out of `Debug` output.

- **Keep the guide's examples compiling** - The docs live in [`protonemedia/laravel-xss-protection`](https://github.com/protonemedia/laravel-xss-protection), whose CI compiles every Rust example in them against the published crate. A line that starts with `# ` compiles with the example but is hidden on the docs site, so use it to define values the example needs instead of leaving the example uncompiled.

- **Keep parity with the Laravel PHP package** - `tests/php_parity.rs` replays requests that `scripts/record-php-middleware.php` recorded from the PHP middleware. After you change behaviour that both frameworks share, record the fixture again with `php scripts/record-php-middleware.php /path/to/laravel-xss-protection > tests/fixtures/php_middleware.json`, using a checkout with its Composer dependencies installed. Add a deliberate difference to `KNOWN_DIFFERENCES`, along with the docs page that explains it. `tests/fixtures/voku_corpus.json` and `tests/fixtures/benign.json` hold what voku/anti-xss returns on PHP. Record them again with `scripts/record-voku-corpus.php` when the crate follows a newer voku/anti-xss release.

- **Check that the tests can fail** - `python3 scripts/check-mutations.py` breaks one behaviour at a time, runs the tests and restores the file. Every mutation should be reported as killed, except the ones marked equivalent. Add a mutation when you add a behaviour, and a test when one survives.

- **Document any change in behaviour** - Make sure the `README.md`, the `CHANGELOG.md` and the docs in `protonemedia/laravel-xss-protection` are kept up-to-date.

- **Consider our release cycle** - We try to follow [SemVer v2.0.0](https://semver.org/). Randomly breaking public APIs is not an option. The crate supports every `laravel-rust` 0.3 release, and CI tests the lowest and newest of them.

- **One pull request per feature** - If you want to do more than one thing, send multiple pull requests.

- **Send coherent history** - Make sure each individual commit in your pull request is meaningful. Please [squash](https://www.git-scm.com/book/en/v2/Git-Tools-Rewriting-History#Changing-Multiple-Commit-Messages) any intermediate commits you made while developing before submitting.

**Happy coding**!
