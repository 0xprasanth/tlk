# Contributing to tlk

For suspected vulnerabilities, follow the [security policy](SECURITY.md).
For other bugs, [open an issue](https://github.com/0xprasanth/tlk/issues/new)
with your operating system, the output of `tlk --version`, and steps that
reproduce the problem with a disposable file.

## Build and test a change

1. Fork the repository and create a branch from `main`.
2. Install the [build dependencies](README.md#install-build-dependencies),
   Python 3, and Clang.
3. Build and run the local executable from the repository root.

   ```sh
   make
   ./tlk --help
   ```

4. Add a case to [tests/cli.py](tests/cli.py) for any change in CLI behavior.
   Use sample data and a throwaway passphrase.
5. Run both test suites and check the diff.

   ```sh
   make test
   make test-sanitize
   git diff --check
   ```

## Open a pull request

Describe the problem, the change, and the checks you ran. For changes to the
file format or replacement logic, explain how you tested existing encrypted
files and what happens if a write fails.
