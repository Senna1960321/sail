# Security Policy

## Supported Versions

Sail is currently in `0.x` pre-release development. Security fixes land on the `master` branch and are included in the latest tagged release; older `0.x` releases do not receive backported patches.

| Version | Supported |
| --- | --- |
| `master` / latest `0.x` release | Yes |
| Older `0.x` releases | No |

## Reporting a Vulnerability

Please do **not** open a public GitHub issue, discussion, or pull request for suspected security vulnerabilities.

Report security issues privately through [GitHub Private Vulnerability Reporting](https://github.com/peakpassvpn/sail/security/advisories/new).

When submitting a report, please include as much of the following as applies:

- The affected commit SHA or release tag, target platform, and Cargo feature set.
- A minimal configuration or reproduction (with any real keys, tokens, or endpoints removed).
- Expected versus observed behavior and the security impact (for example, memory unsafety, authentication bypass, traffic leak, or denial of service).

Maintainers review private advisory reports, coordinate validation and remediation before public disclosure, and credit reporters in the published advisory unless anonymity is requested.
