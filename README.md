<p><img src="logo.svg" alt="Wardfix" width="72" height="72"></p>

# Wardfix SDKs

Client libraries for [Wardfix](https://wardfix.com): licenses, offline passes, signed updates and security notices for the
programs you ship. Every SDK here follows one specification, [`sdk/SPEC.md`](sdk/SPEC.md).

| Language | Folder | State |
|---|---|---|
| Python | [`sdk/python`](sdk/python) | passed |
| C# / .NET | [`sdk/csharp`](sdk/csharp) | passed |
| C++ | [`sdk/cpp`](sdk/cpp) | passed (Windows only) |
| JavaScript (Node.js) | [`sdk/javascript`](sdk/javascript) | passed |
| Java | [`sdk/java`](sdk/java) | passed |
| Go | [`sdk/go`](sdk/go) | passed |
| Rust | [`sdk/rust`](sdk/rust) | passed |
| Ruby | [`sdk/ruby`](sdk/ruby) | **UNVERIFIED: never run** |
| PHP | [`sdk/php`](sdk/php) | **UNVERIFIED: never run** |

"Passed" means: the SDK's own tests, and the whole conformance check (every test vector and a real session against a running
Wardfix server), passed on Windows 11 x64. Nothing was run on Linux or macOS. Each SDK's README says exactly which compiler or
runtime was used and what was not tried. Ruby and PHP were written to the same specification but have never run: test them
yourself before you use them.

## Using one

Each folder has a README with installation, a short example and every method. Your program needs the public values of your
product: the Wardfix dashboard shows them on the product's *Overview* tab. None of them is secret.

The SDKs are not yet published to package registries (PyPI, npm, NuGet, Maven Central, crates.io and so on).

## Checking an SDK

[`sdk/conformance/vectors.json`](sdk/conformance/vectors.json) holds the test vectors, and
[`docs/test-vectors.json`](docs/test-vectors.json) the protocol's basic values. With Python 3.9 or later:

```
python sdk/conformance/run.py --only vectors --command "<command that starts the SDK's conformance driver>"
```

The scenario part of the check starts a real Wardfix server, so it runs only where the server's code is.

## License

MIT, see [LICENSE](LICENSE). Libraries included in `sdk/cpp/third_party/` keep their own licenses.
