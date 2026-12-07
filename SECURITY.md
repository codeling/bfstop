# Security Policy

## Supported versions

BFStop is released as one package, `pkg_bfstop`, which installs the library,
the system, task, quick icon and console plugins and the component together,
all with the same version. Install and update the package, not its parts.

| Version | Joomla!    | Security fixes |
| ------- | ---------- | -------------- |
| 2.0.x   | 5.4, 6     | yes            |
| 1.5.x   | 4, 5.0-5.3 | no             |
| older   |            | no             |

Security fixes are made for the latest 2.0.x release; please check that a
problem is still there in it. 1.5.x is no longer maintained: Joomla! 4 has
reached its end of life, and sites on Joomla! 5.0-5.3 can update Joomla! and
then BFStop.

The packages are published on
[GitHub](https://github.com/codeling/bfstop/releases), from 2.0 on with
SHA-256 sums and a build provenance attestation (see `package/README.md`),
and offered to installed sites by the update server at `https://bfstop.de`.

## Reporting a vulnerability

Please report suspected vulnerabilities by email to **security@bfstop.de**
rather than in a public issue or pull request, so that a fix can be
available before details are public.

It helps to include:

- the affected version(s) of BFStop, and the Joomla! and PHP versions,
- the relevant settings (blocking mode, proxy settings, ...),
- steps to reproduce, or a proof of concept, and what an attacker gains.

## What is and isn't in scope

BFStop sits in front of the login of a Joomla! site and decides which
requests to reject, so these are the kind of reports which are most useful:

- ways around a block or the failed-login counting (for example by faking
  the client address, or by reusing an unblock link),
- ways to get someone else blocked, or to make the plugin tie up the server,
- ways to read or change data (settings, blocks, logged usernames) without
  the necessary permissions, and cross-site scripting in the backend views.

Settings are changed by users with the `core.admin` permission for
`com_bfstop`. They can, among other things, choose the directory in which the
plugin writes its `.htaccess` file, so grant that permission only to people
you trust with the web server's configuration for your site.

## Third-party code

The plugin ships a copy of MaxMind's `maxmind-db/reader` in `library/src/Helper/Geo`
(the exact version is pinned in `composer.lock`). A weekly CI job and
Dependabot report new releases and security advisories, and CI fails if the
copy deviates from the pinned version. Releases are only made with the latest
reader; see the "GeoIP reader" section of README.md for how to update it. If
you notice that the shipped version is behind, please report it like any other
vulnerability.
