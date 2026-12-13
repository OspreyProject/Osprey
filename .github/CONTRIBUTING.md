# Contributing

Thanks for helping. Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

Report security vulnerabilities privately as described in [SECURITY.md](../SECURITY.md), not in a public issue.

## Bugs and feature requests

Open an issue with a clear title. For a bug, give the exact steps to reproduce it and what you expected instead. For a
feature, describe the change and an example of how it would be used.

## Pull requests

- Fill in the pull request template, and add screenshots for anything visible.
- Add or update tests for what you change.
- Run the same checks as CI before you push (CI uses jshint 2.13.6, installed with `npm install -g jshint@2.13.6`):

  ```
  jshint src/main
  node --test src/test/*.test.js
  ```

- Check coverage, which the project keeps at 100% for lines, branches, and functions:

  ```
  node src/test/coverage.js --check
  ```
