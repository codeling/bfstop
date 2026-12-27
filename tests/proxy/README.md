# Proxy test rig

A local, manually usable test rig that runs BFStop behind reverse proxies,
load balancers and a simulated CDN, in **rootless podman** on a developer
machine. It shows which address BFStop records and blocks in each setup,
what its setup assistant makes of the request, and what each blocking
mode really enforces behind the proxies.

The rig is for development only: everything binds to 127.0.0.1, and the
passwords in `.env.example` protect a throw-away site. Nothing here is part
of the package, and the rig never changes the plugin, library or component.

## Prerequisites

- podman ≥ 4 running **rootless**, with the **netavark** network backend.
  `podman info --format '{{.Host.NetworkBackend}}'` must say `netavark`: the
  rig needs fixed container addresses and name resolution between the
  containers (aardvark-dns). `proxy.sh` checks this and stops with a message
  if it isn't so. It was developed with podman 5.4.2 and pasta.
- A compose provider. **podman-compose** (1.3.0 tested) is the one the rig
  is built for. The compose files are plain Compose spec, plus an `x-podman`
  extension that other providers ignore. `proxy.sh` calls `podman-compose`
  directly and falls back to `podman compose`.
- bash, tar, findmnt or stat on the host. PHP and zip are **not** needed
  there: the package is built inside the Joomla container.
- About 2 GB of disk space for images and the site, and network access on
  the first run (images, and the Joomla download, which is checked against
  `tests/ci/joomla-checksums.sha256`).
- **`DATA_DIR` must be on a local filesystem** such as ext4, xfs or btrfs.
  It holds the Joomla root, Caddy's CA and the download cache, and defaults
  to `tests/proxy/data`. A VirtualBox shared folder (vboxsf), sshfs, NFS or
  SMB doesn't work: rootless containers can't use it as a writable web root
  (fixed owners and modes, no supplementary groups inside the user
  namespace). `proxy.sh` refuses such a `DATA_DIR`. If the checkout itself
  is on such a filesystem, set `DATA_DIR` in `.env` (or in the environment:
  `DATA_DIR=~/.local/share/bfstop-proxy ./proxy.sh ...`) to a local
  directory. The containers never mount the checkout itself: `proxy.sh`
  copies what they need into `DATA_DIR` (see "How it works").

## Quick start

    cd tests/proxy
    ./proxy.sh test caddy-tls     # builds images, installs Joomla + BFStop (first run: a few minutes), runs the checks
    ./proxy.sh test all           # every scenario, one after the other (about 7 minutes)
    ./proxy.sh up lb              # start a scenario to look around by hand
    ./proxy.sh status             # containers, addresses, URLs, credentials
    ./proxy.sh client a -sS http://bfstop.test/whoami.php
    ./proxy.sh blocks             # what BFStop recorded
    ./proxy.sh down               # stop (site and database stay)
    ./proxy.sh reset              # wipe the site, the database and the CA

The first `up` creates `.env` from `.env.example`. Change `.env` there:
network, ports, `DATA_DIR`, versions, passwords.

Commands of `proxy.sh`:

| Command | What it does |
|---|---|
| `site <joomla> [package] [options]` | **Wipes the site** and makes a new one: Joomla 4.4, 5.0, 5.3, 5.4, 6.1, 6.2 (or a full version) with `none` (default), `previous` (1.5.2), `checkout` or a zip. `--topology=<scenario>` (default `direct`), `--db=pgsql`, `--no-setup`. |
| `prepare [<case> ...]` | **Wipes the site** and sets up the initial conditions of a case of the 2.0 test checklist. Without a case: the list. See "The 2.0 test checklist". |
| `sef on\|off`, `menu on\|off` | Joomla's search engine friendly URLs; menu items for the password reset and the username reminder. |
| `language <tag>` | The administrator's language (installed by `prepare h13`). |
| `up <scenario>` | Builds the images if needed and stops the running scenario. Starts `compose.yml` + `scenarios/<scenario>.yml`, installs Joomla and BFStop on the first run, and applies the scenario's settings (`scenarios/<scenario>.sh setup`). |
| `down` | Stops the scenario's containers. The site (in `DATA_DIR`) and the database (volume `<project>_db-data`) stay. |
| `reset` | `down`, and removes the database volume, the Joomla root, Caddy's CA and the staged copies. The download cache stays. |
| `status` | Containers with their addresses, URLs inside and outside the rig, credentials. |
| `sync` | Copies plugin, component, library and the console, task and quick icon plugins from the checkout into the Joomla root(s), with `plugin/deploy.sh` and `component/deploy.sh`. No rebuild, no reinstall. After a schema change, use `reset`. |
| `client <a\|b> <curl args>` | Runs curl inside a client container: the request comes from that client's address. |
| `logs <service>` | `podman logs` of a service (`caddy`, `haproxy`, `joomla1`, ...). `logs bfstop` prints BFStop's log file. |
| `blocks` | BFStop's tables (blocks, failed logins, known addresses, offences, allow list) and the end of its log, from the db container. |
| `test <scenario\|all>` | Runs `up` (its output goes to `DATA_DIR/up.log`) and then the scenario's checks. Exits non-zero if a check failed. |
| `build` | Rebuilds the rig's two images, e.g. after changing `images/`. |
| `cli <args>` | `php cli/joomla.php <args>` on joomla1, e.g. `./proxy.sh cli bfstop:status`. |
| `install [checkout\|previous\|<zip>] [--web] [--url=<url>]` | Installs or updates BFStop in the running site: with `extension:install` on joomla1, or with `--web` uploaded in the backend as client-a, through the scenario's front proxy. Prints the versions, which extensions are enabled and `bfstop:status`. See "First install and update". |
| `fail <a\|b\|browser> [count] [url]` | Failed logins of a client: 1 by default, against the front proxy by default. `browser`: from the address of your browser (through the forward proxy). |
| `unblock <address>` | Lifts the blocks of an address: `bfstop:unblock` on 2.x, or for 1.x the SQL from BFStop's README. |

## The 2.0 test checklist

The initial conditions for the manual tests of
[issue #250](https://github.com/codeling/bfstop/issues/250), section 3.
Each `prepare` takes a few minutes, wipes the site, and ends with the next
steps to do by hand. It doesn't run the tests.

    ./proxy.sh prepare                  # the list of cases and options
    ./proxy.sh prepare h3 4.4           # Joomla 4.4 with 1.5.2
    ./proxy.sh prepare h6 --sef=off     # 2.0, blocked browser, mail
    ./proxy.sh site 6.2                 # just Joomla 6.2, without BFStop
    ./proxy.sh site 5.4 checkout        # Joomla 5.4 with 2.0

| Case | Initial condition |
|---|---|
| h1 | 1.5.2 with data; settings `unsaved`, `noblock`, `htaccess` or `delays` |
| h2 | 1.5.2 with 1,000,000 failed logins (`--rows`, `--time-limit`) |
| h3 | 1.5.2 on Joomla 4.4, 5.0, 5.3, 5.4 or 6.2, with a local update server offering 2.0.0 (`--live-updates`: the real one) |
| h4 | 1.5.2 behind `caddy-tls`, `chain`, `cdn` or `lb` |
| h5 | 2.0 with non-default settings and some entries |
| h6 | 2.0, mail, your browser's address blocked; `--sef`, `--menu` |
| h7 | 2.0 and mail: `unblock` (unblock mails on) or `proxy-warning` (behind Caddy, no proxy settings) |
| h8 | 2.0 "Login Only", `--protect`, the API's basic authentication, TOTP for the frontend user |
| h9 | 2.0 blocking with `.htaccess` (`apache`) or nginx's deny file (`nginx`), 5 minute blocks |
| h10 | 2.0 with your GeoLite2 database (`--mmdb=FILE`) |
| h11 | 2.0 with data and a log, to uninstall |
| h12 | PostgreSQL, Joomla without BFStop |
| h13 | All of BFStop's languages (needs the internet), then 2.0 with the assistant pending or 1.5.2 |
| h14 | 2.0 with old data and the maintenance task due, for the `lazy` scheduler or `cron` |

For release step 6.4, run h3 with each Joomla version.

Notes:

- Mail goes to the service `mail` (Mailpit): http://127.0.0.1:8025/.
- After `site` or `prepare`, `up <scenario>` keeps BFStop's data and
  settings and only changes the topology and Joomla's "Behind Load
  Balancer" and `force_ssl`. `test` refuses such a site: `reset` first.
- A real reverse proxy, Cloudflare and your own site's data (h1, h4, h14)
  can only be tested on a real site.

## Topology

One network, `<project>_rig`, `172.31.77.0/24` by default (`RIG_NET` in
`.env` sets the first three octets). Every service has a fixed address, so
BFStop sees different, predictable client addresses.

| Service | Address | What it is |
|---|---|---|
| db | .5 | MariaDB 11.4.13 |
| postgres | .6 | PostgreSQL 17.12, only for a site with `--db=pgsql` |
| mail | .7 | Mailpit 1.35.1: catches the site's mail |
| caddy | .10 | Caddy 2.11.9: TLS with `tls internal` (Caddy's own CA) |
| haproxy | .11 | HAProxy 3.4.8 in HTTP mode, `option forwardfor` |
| haproxy-tcp | .12 | HAProxy 3.4.8 in TCP mode: port 80 plain, port 81 with the PROXY protocol |
| cdn-sim | .13 | nginx 1.31.10 forwarding like Cloudflare: sets `CF-Connecting-IP`, appends to `X-Forwarded-For` |
| nginx | .14 | nginx 1.31.10 including BFStop's deny file (topology nginx) |
| joomla1 | .21 | Joomla 6.2.2, PHP 8.5, Apache (the newest pair of `tests/ci/matrix.json`) |
| joomla2 | .22 | the second node (scenarios lb and blockmodes) |
| client-a | .101 | Alpine 3.24.4 with curl. Tests run in it with `podman exec`. |
| client-b | .102 | the same: the "other visitor" who must not be affected |
| browser | .103 | tinyproxy: the forward proxy for your browser, published on `127.0.0.1:3128` (see "Looking around by hand") |

The scenario's front proxy has the network alias `bfstop.test`. The nodes are
reachable as `joomla1` and `joomla2`, and the proxies by their service names.

The Joomla image is `docker.io/library/joomla:6.2.2-php8.5-apache` with its
entrypoint removed. Joomla itself is installed from the verified release
download, not from the image. Two changes to the image matter:

- The official image **enables `remoteip.conf`**: `RemoteIPHeader
  X-Forwarded-For` with all private ranges trusted. Apache would then replace
  REMOTE_ADDR before PHP runs, BFStop would never see a proxy, and any client
  on a private network could pick its address (scenario spoof shows this).
  The rig's image switches the configuration off.
- `X-Node: <node>` is added to every response, so the tests can tell which
  node answered. Port 81 accepts the PROXY protocol (mod_remoteip), for
  scenario tcp-lb.

## Scenarios

Each scenario is an override file, `scenarios/<name>.yml`, with its proxies,
and a script, `scenarios/<name>.sh`. `setup` applies the settings and `test`
runs the checks. The script prints one line per check:

- `PASS` / `FAIL`: what BFStop must do. A FAIL prints the evidence: what the
  node saw (`whoami.php`), the recorded failed logins and blocks, and BFStop's
  log. The script then exits non-zero.
- `FINDING`: behaviour worth knowing that isn't a test failure: limits of
  what BFStop can see, or consequences of a setting. These are collected
  below.
- `INFO`: context, such as what the setup assistant says.

Every check starts from empty BFStop tables, an empty log and no `.htaccess`
block section. Each scenario applies the proxy settings with
`php cli/joomla.php bfstop:setup ...`, the way an administrator would. After
that it writes the settings the tests need to be deterministic straight into
the params of `com_bfstop`, as `IntegrationTestCase::setSettings` does,
because the console command has no options for them: `blockNumber=3`, all
risk signals off (they lower the number of attempts, depending on the user
agent and the username), notifications off, log level INFO. The script
prints the settings it applied (`settings: ...` lines).

A failed login is the frontend login of the normal user with a wrong
password (`lib/login.sh`, run inside the client). It opens the form once
(session cookie and form token), then posts. Joomla keeps sessions in the
database, so both nodes accept the same session.

| Scenario | Path | What it proves |
|---|---|---|
| `caddy-tls` | client → Caddy (TLS) → joomla1. Joomla: Behind Load Balancer on, `force_ssl=2`. BFStop: Caddy trusted, X-Forwarded-For. | TLS verifies against Caddy's CA. No redirect loop: Joomla sees the site as HTTPS, and its redirects are `https://`. BFStop records and blocks the client, not Caddy. The other client still gets through. |
| `lb` | client → HAProxy (round robin) → joomla1 + joomla2, one database, shared files | Failed logins of one client alternate between the nodes and add up to one block. The blocked client gets 403 from both nodes, the other client 200 from both. HAProxy is never blocked. |
| `chain` | client → Caddy → HAProxy → joomla1. The node sees X-Forwarded-For `client, caddy`. | Reading from the right with the trusted list. {haproxy, caddy} gives the client. {haproxy} gives Caddy for everybody, and a block of it locks out everybody. {caddy} ignores the header and gives HAProxy. Also shows the setup assistant's scenario, proposal and dry run, and `bfstop:status`, for each. |
| `spoof` | Forged `X-Forwarded-For` / `CF-Connecting-IP`: through Caddy (replaces it), through HAProxy (appends), with a forged trusted hop, directly to joomla1, and without proxy settings | BFStop always records the real client, never the forged address. A direct request is logged as not coming from the proxy. Also covers Joomla's own User Actions Log, and the official image's remoteip.conf. |
| `tcp-lb` | client → HAProxy in TCP mode → joomla1. Port 80 without any header, port 81 with the PROXY protocol (mod_remoteip). | Without a header, BFStop sees the balancer's address. The assistant says "direct" (A), and a block hits everybody. With the PROXY protocol, REMOTE_ADDR is the client and `--no-proxy` is right. |
| `cdn` | client → cdn-sim → joomla1. BFStop: cdn-sim trusted, header CF-Connecting-IP. | BFStop records the client. A forged CF-Connecting-IP is overwritten by the CDN, and ignored when sent directly to a node. |
| `blockmodes` | caddy-tls and lb again, blocking through `.htaccess`. joomla2 first with shared, then with separate files. | What the web server enforces (a static file, `README.txt`) against what BFStop's PHP check enforces (the site). Shared and separate files per node. Lifting a block on one node. The proxy's address in `.htaccess`. |

Two more topologies have no checks, only `up`: `direct` (no proxy) and
`nginx` (nginx in front, including the deny file).

Not done (yet): a php-fpm + nginx node.

## Rootless podman: what to know

- **The host can't reach container addresses.** In rootless mode, the rig
  network lives in podman's network namespace, and 172.31.77.x isn't routed
  from the host. That's why every test runs inside a client container
  (`podman exec`), whose address is exactly what BFStop should see.
- **Published ports hide the client.** The front proxy publishes
  `127.0.0.1:8080` (HTTP) and, for the Caddy scenarios, `127.0.0.1:8443`.
  A connection through them reaches the proxy from a NAT'd address. With
  netavark's rootlessport the proxy sees **its own address**: Caddy reports
  X-Forwarded-For `172.31.77.10`, which is itself. BFStop can't read a client
  from that, and counts against the proxy's address. The setup assistant's
  proxy step stops with "This header of your request doesn't end in an
  address which isn't one of the trusted proxies" (the dry run says
  `unusable`). That's why the rig has the **browser forward proxy**
  (service `browser`, `.103`). Use it for anything in the browser that
  depends on your address (see "Looking around by hand"). The published
  ports are only good for looking at pages. Why the forward proxy helps:

  ```
  published port:  browser --127.0.0.1:8443--> [rootlessport] --TCP from 172.31.77.10--> Caddy (.10) --XFF: .10--> joomla1
                   Caddy sees its own address as the peer: X-Forwarded-For "172.31.77.10".
                   BFStop: REMOTE_ADDR .10 is trusted -> read the header from the right -> .10 is trusted
                   too -> nothing left -> "unusable", falls back to .10 (the proxy)

  forward proxy:   browser --127.0.0.1:3128--> [rootlessport] --> tinyproxy (.103)
                   tinyproxy --new TCP from 172.31.77.103--> Caddy (.10) --XFF: .103--> joomla1
                   BFStop: REMOTE_ADDR .10 is trusted -> last entry .103 isn't -> client .103
  ```

  A proxy (Caddy, HAProxy, ...) only ever sees the address of the TCP
  connection that arrives at it, and that's what it writes into
  X-Forwarded-For. The published port's forwarder doesn't pass your browser
  on: it opens a new connection inside the container's network namespace,
  whose source is the container's own address. Every browser request
  arrives "from Caddy". The forward proxy is an ordinary host on the rig
  network that opens its own connections to Caddy, from `.103`, so Caddy
  sees a visitor that isn't itself and puts that address into the header.
  The address translation still happens, between your browser and
  tinyproxy, a hop nothing in the rig looks at. tinyproxy adds no header:
  HTTPS goes through a CONNECT tunnel (TLS between your browser and Caddy,
  which tinyproxy can't change), and on plain HTTP its Via and X-Tinyproxy
  headers are off. To BFStop, the browser is a visitor at `.103`, like
  client-a at `.101`, just driven from your desktop. On a real site this
  problem doesn't exist: the visitor's own connection reaches the proxy.
- **No root anywhere.** No sudo, no ports below 1024 on the host, no
  `network_mode: host`, no privileged containers, no docker socket. Inside
  the containers, the proxies run as the container's root so that they can
  bind port 80/443. That root is your own UID on the host.
- **UID mapping of the Joomla root.** The Joomla nodes run with
  `userns_mode: keep-id` (your UID is the same number inside) and
  `APACHE_RUN_USER=#<your UID>`: Apache's workers run as you. The Joomla
  root in `DATA_DIR/joomla` belongs to you on the host, and Apache can write
  it: Joomla installs extensions, BFStop writes `.htaccess`. That means no
  chown, no world-writable files, and `sync` and an editor work directly.
  Apache's parent process runs as the container's root, a subordinate UID
  on the host. The alternative, Apache as `www-data` (a subordinate UID),
  would need `podman unshare chown` after every sync.
- **SELinux:** mounts carry `:z` (shared label), because both nodes mount the
  same root in shared mode (`:Z` would make it private to one container).
  Where SELinux is off, the label does nothing.
- **Pods:** podman-compose puts services into a pod by default, and a pod
  can't have containers with `keep-id`. `x-podman: in_pod: false` in
  `compose.yml` turns that off.
- **`depends_on`** becomes a hard podman dependency in podman-compose: a
  container can't be removed while one that depends on it exists.
  `blockmodes.yml` leaves it out for joomla2, which its test replaces.
- **Fresh containers on every `up`:** `up` always stops the running
  scenario first. The site and the database stay. Re-running `up` on running
  containers makes podman-compose print "name already in use" errors.

## How it works

- `proxy.sh` reads `.env`, then `.env.example` for anything missing. A
  variable already set in the environment wins over both. It exports
  `DATA_DIR` as an absolute path, plus `HOST_UID` and `HOST_GID`.
- On every `up`, `proxy.sh` copies the checkout (without `.git`, `vendor`,
  `build`, zips and `tests/proxy/data`) to `DATA_DIR/src`, for the package
  build. It copies `lib/` and `config/` to `DATA_DIR/rig`. The containers
  mount those copies, never the checkout, which may be on a filesystem they
  can't read. **Configuration changes take effect with the next `up`.**
- `lib/init.sh` runs inside joomla1 as your UID. It does what
  `tests/ci/install-joomla.sh` does, with its parts:
  `tests/ci/download-joomla.sh` (SHA-256 checked) and Joomla's CLI
  installer. It builds the package with `package/build.sh` and installs it
  with `extension:install`. The admin and the normal user come from `.env`.
  It sets `mailonline=false` and activates the plugin with
  `bfstop:setup --no-proxy`.
- `www/whoami.php` and `www/rig-detect.php` are dev-only pages that `up` and
  `sync` copy into the Joomla root. `whoami.php` shows what a node sees:
  REMOTE_ADDR and every forwarding header. `rig-detect.php` runs BFStop's own
  `ProxyDetector` and `IpHelper` from the installed library on the request,
  with the stored settings. It shows the setup assistant's scenario (A–E),
  its proposal, the dry run of the stored settings (the address BFStop
  takes) and the "Behind Load Balancer" hint.
- Joomla's options (`behind_loadbalancer`, `force_ssl`) are written into
  `configuration.php` directly, not with `config:set`. That command only
  changes options the file already has, and the CLI installer doesn't write
  `behind_loadbalancer`. Also, `config:set force_ssl=2` fails on Joomla 6.2.0:
  it probes `https://<host>/` first, and its error handling calls
  `setUserState()`, which the ConsoleApplication doesn't have.

## First install and update

What the first `up` after a `reset` installs is set by two variables, in
`.env` or on the command line:

| `BFSTOP_INSTALL` | Installs |
|---|---|
| `checkout` (default) | the package built from this checkout (`package/build.sh`) |
| `previous` | the release named in `tests/ci/previous-release.sha256` (1.5.2), downloaded from GitHub and checked against that SHA-256 (`tests/ci/fetch-verified.sh`), as the CI upgrade test does |
| `none` | Joomla only |
| a path to a zip | that package |

With `BFSTOP_SETUP=1` (the default), the rig completes the setup
(`bfstop:setup --no-proxy`; for 1.x it enables the plugin, which 1.x
installs disabled) and applies each scenario's settings on every `up`. For
1.x that means the plugin's thresholds only, because 1.x has no proxy
settings. With `BFSTOP_SETUP=0`, the rig leaves BFStop's setup and settings
alone, so you can go through them yourself. Joomla's options for the
scenario (Behind Load Balancer, force_ssl) are applied either way.

`./proxy.sh install <checkout|previous|zip>` then installs or updates
BFStop in the running site. Without options it uses `extension:install` on
the command line. With `--web` it logs in to the backend as the
administrator and uploads the package on System → Install → Extensions,
from client-a through the scenario's front proxy. That is the browser
update BFStop's installer script looks at, the one that disables the plugin
behind a proxy. `--url=` picks another way in, e.g.
`--url=http://joomla1` to go around the proxy. Afterwards `install` shows
the versions, the enabled extensions and `bfstop:status`. To do the upload
yourself, use the browser through the forward proxy (see "Looking around by
hand").

`test` and `sync` are for an installation of the checkout's version, and
refuse anything else. `./proxy.sh install checkout` brings a site there.

Examples (all run in the VM this rig was built in, on Joomla 6.2.0):

    # update 1.5.2 -> checkout through the backend, behind Caddy
    ./proxy.sh reset
    BFSTOP_INSTALL=previous ./proxy.sh up caddy-tls
    ./proxy.sh fail a 3                 # 1.5.2 counts everybody under Caddy's address, and blocks it
    ./proxy.sh client b -s -o /dev/null -w '%{http_code}\n' --cacert /ca/root.crt https://bfstop.test/   # 403
    ./proxy.sh unblock 172.31.77.10     # the admin is locked out too: lift it first
    ./proxy.sh install checkout --web   # -> plugin disabled, "Disabled by the update: proxy"
    # now the setup assistant in the browser, through the forward proxy

    # the same update on the command line, with Behind Load Balancer on
    ./proxy.sh install checkout         # -> "Disabled by the update: loadbalancer"

    # first install through the backend, behind the load balancer
    ./proxy.sh reset
    BFSTOP_INSTALL=none ./proxy.sh up lb
    ./proxy.sh install checkout --web   # -> installed, plugin disabled until the assistant has run

    # first install as the CLI leaves it, nothing completed
    ./proxy.sh reset
    BFSTOP_SETUP=0 ./proxy.sh up caddy-tls

The CI upgrade test runs on Joomla 5 only. 1.5.2 installs and works on
Joomla 6.2.0 in the rig. To use Joomla 5 as CI does, set
`JOOMLA_VERSION=5.4.12` and `JOOMLA_IMAGE=docker.io/library/joomla:5.4.12-php8.2-apache`
in `.env`, then `reset` (I haven't run that combination in the rig).

## Adding a scenario

1. Pick a fixed address for each new service (`.10`–`.19` for proxies) and
   add it to `load_env_files` in `lib/common.sh` (`IP_...`).
2. Write `scenarios/<name>.yml` with the proxies. Mount configuration from
   `${DATA_DIR:-./data}/rig/config/...` (put the file in `config/`). Give the
   front proxy the alias `bfstop.test`. Publish only to `127.0.0.1`, above
   1024. Pin image tags.
3. Write `scenarios/<name>.sh` (copy `cdn.sh`): `setup` resets the state with
   `reset_bfstop_state`, sets Joomla's options with `joomla_config`, and
   applies BFStop's settings with `apply_settings <bfstop:setup options>`.
   `test` checks with `pass` / `fail` / `check` / `finding`, sends failed
   logins with `failed_logins <a|b> <url> <count> [curl options]`, reads
   `recorded_failed` / `recorded_blocks`, and ends with `summary <name>`.
   Make it executable.
4. Add the name to `SCENARIOS` in `lib/common.sh`, and to the table above.

## Looking around by hand

    ./proxy.sh up caddy-tls
    ./proxy.sh client a -sS --cacert /ca/root.crt https://bfstop.test/whoami.php
    ./proxy.sh client a -sS --cacert /ca/root.crt https://bfstop.test/rig-detect.php
    ./proxy.sh client a -sS -H 'X-Forwarded-For: 1.2.3.4' http://joomla1/whoami.php
    ./proxy.sh cli bfstop:status
    ./proxy.sh cli bfstop:unblock 172.31.77.101
    ./proxy.sh blocks
    ./proxy.sh logs caddy
    podman exec -it bfstop-proxy-db mariadb -uroot -prig-db-root-password bfstop

**In a browser, through the forward proxy (recommended):** set
`127.0.0.1:3128` (`BROWSER_PROXY_PORT`) as the browser's HTTP **and** HTTPS
proxy. A separate browser profile keeps this away from your normal browsing:
`firefox -P` (Settings → Network Settings → Manual proxy configuration,
"Also use this proxy for HTTPS"), or
`chromium --user-data-dir=/tmp/rig --proxy-server=127.0.0.1:3128`. Then open
the rig's own URLs, without ports and without an `/etc/hosts` entry:
`https://bfstop.test/` (caddy-tls, chain, spoof, blockmodes),
`http://bfstop.test/` (lb, tcp-lb, cdn), and `http://joomla1/` or
`http://joomla2/` to go around the proxies. The backend is at
`/administrator/` (credentials in `.env`, or `./proxy.sh status`). The
certificate comes from Caddy's local CA: import `DATA_DIR/ca/root.crt` into
that profile (as an authority, for websites), or accept the warning. Your
requests enter the rig from `172.31.77.103`, the way a visitor's would:
the setup assistant sees a proxy with your address in the header, and its
proxy step goes through. Proposing to trust `172.31.77.10` for
caddy-tls gives `172.31.77.103` as your address. `rig-detect.php?trusted=<proxies>&header=HTTP_X_FORWARDED_FOR`
shows that dry run without saving anything. Failed logins from the browser
are counted under `.103` and block only the browser.

**Through the published ports:** with `127.0.0.1 bfstop.test` in
`/etc/hosts`, `https://bfstop.test:8443/` or `http://bfstop.test:8080/`.
That's fine for looking at pages, but the proxy sees each request as coming
from itself (see above). The setup assistant can't get past the proxy step,
and failed logins block the proxy. Caddy's redirect from
`http://bfstop.test:8080/` goes to `https://bfstop.test/`, without the port.

## Findings

What the rig showed about BFStop behind proxies (Joomla 6.2.0, BFStop
2.0.0 from this checkout). These are reports, not changes: none of them was
fixed here.

1. **A proxy chain with only the nearest proxy trusted counts every visitor
   under the next proxy's address**, and the setup assistant proposes exactly
   that (scenario chain). Behind Caddy → HAProxy, the assistant sees scenario
   B and proposes to trust HAProxy only, the address the request came from.
   With that, BFStop takes Caddy's entry as the client. Its dry run shows
   `172.31.77.10`, a private address rather than the administrator's. Three
   failed logins of one client then block Caddy, and every visitor gets 403.
   The admin mail would warn that the address may be a proxy
   (`BlockPolicy::mayBeProxy`), but nothing prevents the block. A hint in the
   assistant when the dry-run address is itself non-public with a forwarding
   header ("another proxy in front? trust it too") would catch this.
2. **With only the outer proxy of a chain trusted, the header is ignored**,
   and every visitor is counted under the inner proxy's address. That is
   correct by design (the request doesn't come from a trusted proxy).
   BFStop logs a warning, and the dry run says `notTrusted`.
3. **A layer-4 balancer without the PROXY protocol is indistinguishable from
   a direct visitor** (scenario tcp-lb). The assistant says A (reached
   directly) and proposes no proxy settings. BFStop blocks the balancer's
   address, and with it everybody. No BFStop setting can fix this: the
   balancer has to pass the address on (PROXY protocol with mod_remoteip,
   which works with `--no-proxy`, or HTTP mode with a header). The code also
   says the admin mail's proxy warning can't trigger here, since there is no
   forwarding header (not observed: there's no mail server in the rig). Worth
   a paragraph in the docs.
4. **Blocking through `.htaccess` behind a proxy turns away nothing at the
   web-server level** (scenario blockmodes). The entry holds the client's
   address, Apache compares it with the proxy's address, and the blocked
   client still gets static files and every PHP script outside Joomla. Only
   Joomla's pages are refused, by BFStop's own PHP check, which htaccess mode
   still does. The setup assistant's page warns about this (`htaccessProxy`,
   `SetupModel.php:596`), but **`bfstop:setup --block-mode=htaccess` saves it
   without a word**, so the command line lacks that warning.
5. **Without proxy settings behind a proxy, `.htaccess` mode writes the
   proxy's address into `.htaccess`**: Apache then refuses every request
   through the proxy, the administrator's included. The block can only be
   lifted on the command line (`bfstop:unblock` does it cleanly). BFStop
   leaves trusted proxies out of the file (`htaccessAllowed`), but an
   unconfigured proxy isn't known to it. Skipping file entries for addresses
   where `mayBeProxy()` holds (a non-public address with a forwarding header)
   would prevent the lockout.
6. **Separate Joomla files per node: a `.htaccess` block reaches only the
   node that handled the blocking login.** The other node's web server
   doesn't know it. BFStop's PHP check still works on both nodes, because
   the database is shared. Lifting the block on the other node
   (`bfstop:unblock`) leaves the stale entry in the first node's `.htaccess`,
   which keeps refusing the client's direct requests. From the code, not
   observed: that node's daily maintenance removes it. Docs: with separate
   files per node, don't use the htaccess mode.
7. **Not BFStop: Joomla's User Actions Log records the forged address**
   (scenario spoof). With "Behind Load Balancer" on, Joomla's `IpHelper` takes
   the **first** X-Forwarded-For entry. A failed login through HAProxy with a
   forged `X-Forwarded-For: 1.2.3.4` is logged with `1.2.3.4`, while BFStop
   records the real client. BFStop's assistant recommends switching "Behind
   Load Balancer" on wherever BFStop trusts a proxy
   (`ProxyDetector::loadBalancerHint` → `switchOn`), so the docs could
   mention that trade-off. Joomla doesn't change REMOTE_ADDR, so BFStop is
   unaffected.
8. **The official joomla Docker image resolves X-Forwarded-For in Apache**
   (`remoteip.conf`: all private ranges trusted). A client on a private
   network that sends `X-Forwarded-For: 1.2.3.4` straight to the node becomes
   `REMOTE_ADDR=1.2.3.4`. The assistant then sees scenario A, and BFStop (on
   `--no-proxy`, as proposed) records 1.2.3.4. Public clients can't do this,
   but other containers and VPN clients can. Worth a note in the docs: on
   that image, BFStop must stay without proxy settings, and the image's trust
   of every private range is what decides.
9. **What works as designed**, confirmed end to end:
   - Last-entry parsing with trusted hops skipped.
   - Forged headers are ignored, whether sent through a replacing proxy, an
     appending proxy or directly, including a forged "trusted" hop.
   - CF-Connecting-IP is overwritten by the CDN and ignored from untrusted
     peers.
   - Failed logins on two nodes add up to one block, which both nodes
     enforce.
   - `force_ssl` behind a TLS proxy causes no redirect loop.
   - The PROXY protocol with `--no-proxy` works.
   - `bfstop:unblock` takes the address out of `.htaccess`.

10. **BFStop 1.5.2 behind a proxy** (the starting point of an update,
    `BFSTOP_INSTALL=previous`). It has no proxy settings. It takes the
    first *public* address of `Client-IP`, `X-Forwarded-For`, … (headers the
    client controls), else REMOTE_ADDR. Behind Caddy, with only private
    addresses, it counts every visitor under Caddy's address and blocks it:
    after three failed logins of client-a, client-b and the administrator
    get 403 too. That's what 2.0's update and proxy step are for. Here the
    update works as described: through the backend behind the proxy, the
    plugin is disabled ("Disabled by the update: proxy"). On the command line
    with Behind Load Balancer on, it is disabled with reason `loadbalancer`.
    A first install through the backend leaves the plugin disabled until the
    assistant has run.
11. **The 2.0.0 package still has 1.x's description** (`package/pkg_bfstop.xml`).
    It is the text Joomla shows after every install or update: it points to
    "Components → Brute Force Stop Administration", and doesn't mention the
    setup assistant (which only the separate "Action required" message
    does).

12. **`update.xml` lists 2.0.0 to every Joomla version** (`prepare h3 4.4`,
    update server made by `package/update-server.php`): Joomla 4.4.14's
    "Find Updates" shows 2.0.0. The collection's `<extension>` has no
    `targetplatformversion`, which Joomla then takes as its own version.
    Only `update-pkg.xml` is filtered: for Joomla 4.4 it gives the 1.5.2
    download. Checklist H3 says 2.0 must not be offered.

Rig-side observations (Joomla, not BFStop): the CLI installer doesn't write
`behind_loadbalancer`, so `config:set` can't set it, and `config:set
force_ssl=2` crashes on 6.2.0 (see "How it works").
