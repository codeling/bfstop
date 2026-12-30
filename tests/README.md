# Tests

- `Unit/`: tests needing nothing but PHP and [PHPUnit](https://phpunit.de) 11.
- `Integration/`: tests against a real Joomla site with bfstop installed. They
  run every database query of the library and of the component on the site's
  database, and let the plugin react
  to Joomla events as on a live site (failed logins, requests from blocked
  addresses). Skipped if `JOOMLA_ROOT` is not set.

Four integration tests, `UnblockPageHttpTest`, `ParallelLoginHttpTest`,
`MailHttpTest` and `MfaLoginHttpTest`, make real HTTP requests to PHP's built-in web server
running the Joomla site (the status and headers of a response can't be seen
from a CLI process, logins sent at the same time need a server with several
workers, and a login with a second factor takes several requests of one
session; `ParallelLoginHttpTest` needs the curl extension): they test the plugin and component as *installed*
in the site, so after changing them, copy them there first
(`plugin/deploy.sh <joomla dir>` and `component/deploy.sh <joomla dir>`, or run
`tests/ci/install-joomla.sh` again).

`Integration/MailHttpTest.php` checks the mails as they leave the site: the
site sends them by SMTP to [Mailpit](https://mailpit.axllent.org), and the
test reads them from Mailpit's API after a burst of failed logins with a
forged `Host` header. One mail about the block, no address taken from the
request, and an unblock link only with `$live_site`. CI runs Mailpit next to
the database. To run it locally, start `mailpit`, set up the site with
`SMTP_HOST=127.0.0.1` (port 1025 unless `SMTP_PORT` says otherwise) and run
the tests with `MAILPIT_URL=http://127.0.0.1:8025`. Skipped if `MAILPIT_URL`
is not set; the test empties that mailbox.

The classes under test are always loaded from this checkout (`library/`,
`plugin/`, `component/`), not from the copies installed into the Joomla site, so
the site only needs to be set up again when the database schema changes.

- `Upgrade/`: the update from the previous release, run by
  `ci/upgrade-test.sh` only (skipped otherwise): a Joomla site with the
  release named in `ci/previous-release.sha256` (downloaded from the GitHub
  release and checked against that SHA-256), given settings and data in the
  form that version kept them (`Upgrade/fixtures/seed.php`), is updated with
  the package (`$BFSTOP_PACKAGE`). The tests check the versions and schema,
  the migrated settings, the converted tables and addresses, that blocks
  still work, that an update which stopped halfway can be run again, and that
  the package refuses a Joomla version it doesn't support. After a release,
  put the new one into `ci/previous-release.sha256` (the file says how).
- `lint/`: checks of the versions (`check-versions.php`, see
  `package/README.md`), of the language files (`check-language.php`), of the
  release zips built by `deploy.sh zip` (`check-zip.php`) and of the GitHub
  Actions workflows (`check-workflows.php`: every action pinned to a commit
  SHA, with its release in a comment; Dependabot proposes the updates).
- `ci/apache-htaccess.sh`: the block section `HtaccessHelper` writes, checked
  against a real Apache 2.4 (CI job ".htaccess blocks on Apache"): it turns
  away the blocked addresses and doesn't open up what the directory's other
  access controls keep out.
- `Integration/MaintenanceTest.php` is about the daily maintenance: when a request
  has to do it (it didn't run for two days), what it does, and that Joomla's
  Task Scheduler runs it through the task plugin (the scheduler's own
  command line is called, on the installed site).
- `Integration/RequestClassifierTest.php` compares what the plugin's
  `RequestClassifier` says a request does (a login, the unblock page, the
  password recovery) with what the Joomla site under test runs for it
  (`fixtures/classify.php`: Joomla's own `findOption()`, component dispatchers
  and `BaseController::execute()`, with a controller that records the task
  instead of running it). The classifier rebuilds Joomla internals, so this is
  what tells whether a Joomla version still handles requests the way it
  expects; CI runs it on every Joomla version of the matrix.
- `Integration/SetupTest.php` is about the setup assistant: its steps,
  saved through the settings model with the fixes of stored values which
  would keep the settings from being saved (settings of 1.5.2), the dry run
  of the proxy settings, the activation of the plugin, the banners, the
  quick icon, the pages rendered for each kind of request, the optional
  steps (the clean-up after the proxy fix, the .htaccess section of 1.x,
  the steps of settings, hashing the usernames of 1.x, the scheduler), and
  the console commands (called on the installed site). `InstallerScriptTest` has the
  activation model of the installation and the update (the plugin
  disabled by an update behind a proxy, not where the proxy is set up), and
  checks that the update tells the proxy scenarios apart and matches
  trusted proxies as the library does (`ProxyDetector`, whose unit test has
  the table of scenarios, and `IpHelper`). `CloudflareRangesTest` fetches
  Cloudflare's ranges from PHP's built-in web server (with
  `fixtures/cloudflare.php`): no redirect is followed, no long answer read.
- `Integration/QueryCountTest.php` keeps the number of queries a page view, the
  request of a blocked address and a failed login send within limits (the
  scripts of `Integration/fixtures` print the queries when called with
  `--count-queries`). A change which needs another query raises the limit of
  its kind, and the message lists the queries.
- `phpstan/` and `ci/phpstan.sh`: static analysis, see "Static analysis" below.
- `performance/`: not a test, a comparison of what two versions of the plugin
  (by default 1.5.2 and the checkout) cost a Joomla site, see its README. Not
  run by phpunit or CI.
- `proxy/`: a manual test rig in rootless podman (reverse proxies, load balancers, a CDN), see its README. Not run by CI.

GitHub Actions runs everything on each push and pull request, on Joomla 5 and
6 with MySQL, MariaDB and PostgreSQL, see `.github/workflows/ci.yml`. The
sites there have bfstop installed from the package which the "Package" job
built with `package/build.sh` - the zip users would get, kept as an artifact
of the run - whose setup `ci/install-joomla.sh` completes with
`bfstop:setup --no-proxy` (the system plugin installs disabled, see the setup
assistant), and the "Update from the previous release" jobs run
`ci/upgrade-test.sh` with it, on the Joomla 5 sites with MySQL/MariaDB.

### Static analysis

[phpstan](https://phpstan.org) at level 5 analyses `library/src`, `plugin/src`
and `component/*/src` (not the vendored GeoIP reader, `library/src/Helper/Geo`;
not the layouts in `component/*/tmpl`); the configuration is `phpstan.neon`, CI
runs it in the job "Static analysis (phpstan)". Joomla has no stubs package, so
phpstan scans the `libraries/` directory of an unpacked Joomla full package
for the types of Joomla's classes: `tests/ci/phpstan.sh` downloads (and
verifies, like the integration tests do) the newest version of
`tests/ci/matrix.json`, or uses the Joomla in `JOOMLA_ROOT`.

    composer install
    tests/ci/phpstan.sh

The findings that were there when phpstan was introduced are listed in
`phpstan-baseline.neon`; the job fails for any other. Fix a finding by
removing its entry from the baseline together with the code change (phpstan
reports baseline entries that no longer match). Don't add to the baseline for
new code; if it has to be regenerated (after raising the Joomla version, for
example):
`tests/ci/phpstan.sh --generate-baseline phpstan-baseline.neon`, and look at
what changed.

### Joomla versions of the CI matrix

The matrix runs one Joomla version per major version. It is `tests/ci/matrix.json`
(which `ci.yml` reads in a first job), each version with its SHA-256 in
`tests/ci/joomla-checksums.sha256`; raise a version in both files, the lint
checks that they agree. Dependabot can't follow those, so
`.github/workflows/joomla-versions.yml` looks at the releases of
`joomla/joomla-cms` every week (and on demand: Actions, "Joomla versions", Run
workflow - not "Re-run" of an old run, which uses the workflow file of that
run):

- a newer **patch release** of a version in the matrix gets a pull request
  (branch `joomla-versions`) that raises the matrix and adds the checksum. The
  hash is the one of the downloaded package, which must equal the digest GitHub
  lists for the release asset. Compare MD5/SHA1 with downloads.joomla.org
  before merging; that is the check against Joomla's own page. A push with the
  workflow's token doesn't start `pull_request` workflows, so the job starts
  `ci.yml` on the branch itself.
- a release of a **newer minor/major line** (e.g. 6.2 when the matrix has 6.1)
  only gets an issue: whether to support it is a decision.

The database images of the matrix are pinned by their digest (`"digest"`, the
same for every entry of an image; the lint checks it), as the actions are:
what runs in CI is the image that was looked at. Neither Dependabot nor the
weekly job update them; when raising one, take the digest from Docker Hub (or
`docker buildx imagetools inspect <image>`).

For the pull requests, the repository setting "Allow GitHub Actions to create
and approve pull requests" has to be on. The planning and the edits are
`tests/ci/joomla-updates.php` (unit-tested in `tests/Unit/JoomlaUpdatesTest.php`).
Entries of versions which are no longer in the matrix are harmless (the lint
only notes them) and can be removed.

### Database releases of the CI matrix

`.github/workflows/database-versions.yml` compares the database images of the
matrix with the release data of [endoflife.date](https://endoflife.date) every
week (and on demand: Actions, "Database versions", Run workflow). It opens an
issue, once per release, for

- a **long-term support release** of MariaDB or MySQL, or a major release of
  PostgreSQL (which has no separate LTS releases), newer than any in the matrix
- a release in the matrix that has reached its **end of support**

It changes nothing itself: whether to add or keep a release is a decision
(Joomla may still support a database after its end of support). The comparison
is `tests/ci/database-releases.php` (unit-tested in
`tests/Unit/DatabaseReleasesTest.php`).

### PHP releases of CI

The PHP versions CI tests are written out in `.github/workflows/ci.yml` (the
unit tests) and `tests/ci/matrix.json` (the integration tests); Dependabot
doesn't follow them. `.github/workflows/php-versions.yml` compares them with
the release data of [endoflife.date](https://endoflife.date) every week (and on
demand: Actions, "PHP versions", Run workflow). It opens an issue, once per
release, for a release newer than any CI tests, and for a tested release that
has reached its **end of support**. The comparison is
`tests/ci/php-releases.php` (unit-tested in `tests/Unit/PhpReleasesTest.php`).

An entry of the matrix may name a file of Joomla itself in `"tolerate"`: PHP
deprecations raised there don't fail that entry, all others still do. Joomla
6.2 on PHP 8.6 needs it (`spl_object_hash()` in `PluginHelper.php`); remove it
once the entry runs a Joomla version without the call.

### Test coverage

One entry of the integration matrix (the first with MySQL of the newest
Joomla!) also measures which lines the tests run, with pcov. The totals and a
table by class are on the summary page of the CI run; its artifact `coverage`
has the HTML report (which lines) and the Clover XML. No minimum is enforced.

Measured is the code the package installs, without the vendored GeoIP reader
(see `<source>` in `phpunit.xml.dist`). The PHP processes the tests start (the
fixtures, web servers and Joomla!'s console) are counted as well, see
`Support/Coverage/ChildCoverage.php`; the copies installed in the Joomla! site
count for the files of the checkout, as long as they are the same. Not
measured is what only the update test runs.

The class and method figures count only what is covered completely, so they
are far below that of the lines.

To measure locally, install pcov, set up a site as described below, and run

    php -d pcov.directory="$PWD" "$(command -v phpunit)" -c tests/phpunit.xml.dist \
        --coverage-html=build/coverage

## Running locally

Unit tests only:

    phpunit -c tests/phpunit.xml.dist --testsuite unit

For the integration tests, create an empty database, then let
`tests/ci/install-joomla.sh` set up a Joomla site with bfstop in it (it
downloads Joomla, installs it, then builds the package from this checkout
with `package/build.sh` and installs it - or the package
zip given in `BFSTOP_PACKAGE`). The download is only unpacked if its SHA-256 is the one in
`tests/ci/joomla-checksums.sha256`; for a version that isn't listed, add it
there (the file says how to check it) or pass the hash as `JOOMLA_SHA256`. To
keep the downloaded packages for the next run, point `DOWNLOAD_CACHE` at a
directory (CI does so); a package found there is used again only if its SHA-256
still matches. **Everything in that database will be overwritten.** For example,
with PostgreSQL:

    export JOOMLA_VERSION=5.4.12 JOOMLA_ROOT=/tmp/bfstop-joomla \
        DB_TYPE=pgsql DB_HOST=127.0.0.1 DB_USER=postgres DB_PASS=secret DB_NAME=bfstop_test
    tests/ci/install-joomla.sh
    phpunit -c tests/phpunit.xml.dist

`DB_TYPE` is `mysqli` for MySQL/MariaDB. The tests empty the bfstop tables
and change the plugin's settings (restoring them afterwards), so don't point
`JOOMLA_ROOT` at a site you care about.

The update test needs an empty MySQL/MariaDB database and a directory without
a Joomla site in it, and the package to update to:

    package/build.sh
    export JOOMLA_VERSION=5.4.12 JOOMLA_ROOT=/tmp/bfstop-upgrade \
        BFSTOP_PACKAGE=build/pkg_bfstop-$(php tests/lint/check-versions.php --print-version).zip \
        DB_TYPE=mysqli DB_HOST=127.0.0.1 DB_USER=root DB_PASS=secret DB_NAME=bfstop_upgrade
    tests/ci/upgrade-test.sh
