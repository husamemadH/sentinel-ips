# Optional systemd installation for a dedicated lab

For class, use `make lab`. It creates a disposable lab and cleans it up on exit. These example services are for an administrator operating a separate, persistent, isolated teaching environment. The project does not install them on startup. [The release checks](../PROGRESS.md) distinguish unit syntax verification from the exercised disposable lab.

## Identities and prerequisites

| Process | Account | Access |
|---|---|---|
| FastAPI, coordinator and storage | `sentinel-web` | Host loopback, local IPC, private state |
| Capture | `sentinel-capture` | `CAP_NET_RAW` inside the protected lab namespace |
| Journal | `sentinel-journal` | `systemd-journal` group, input restricted to the `sentinel-course` journal namespace |
| Local TCP inventory | `sentinel-listeners` | Unprivileged listener metadata in the lab |
| nftables helper and cleanup | `sentinel-firewall` | `CAP_NET_ADMIN` inside the protected lab namespace |

All services use the `sentinel-ipc` primary group. Runtime directories are 0750. The collectors and helper listen on 0660 Unix sockets with peer UID checks. Keep all accounts dedicated to the project. The journal group grants access to system logs, so the reader must be trusted and its code protected. The dashboard needs no capabilities, journal group or sudo access.

Use a Linux lab with systemd, a system-visible Python 3.12, libpcap, nftables and iproute2. The example expects `/usr/bin/ip` and `/usr/bin/nft`. Verify these paths before installation. Review [systemd's execution settings](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html) for the platform's namespace and capability support, and the [nftables manual](https://netfilter.org/projects/nftables/manpage.html) for the kernel tooling.

## Prepare the lab

Run `make setup check e2e units` as an unprivileged user in a reviewed checkout first. Complete this installation only on an authorized, isolated lab machine. The administration commands below assume administrative access on that machine.

1. Stage the reviewed `src`, `config`, `frontend/dist`, `pyproject.toml` and `uv.lock` under `/opt/sentinel`, retaining their relative paths. Create the environment there with `uv sync --locked --no-dev --python /usr/bin/python3.12` using the trusted system interpreter. Use a system-visible interpreter location if different. Ensure the interpreter, dependency files, source and assets are root-owned and readable by service accounts. They must be outside home directories and unwritable by these accounts. Never add file capabilities to the interpreter.
2. From the checkout, install the account definitions, units and isolated policy. Use new project-specific paths. Preserve existing configuration when upgrading.

```sh
install -m 0644 deploy/sentinel.conf /etc/sysusers.d/sentinel.conf
systemd-sysusers /etc/sysusers.d/sentinel.conf
install -m 0644 deploy/sentinel-*.service /etc/systemd/system/
install -d -o root -g sentinel-ipc -m 0750 /etc/sentinel
install -o root -g sentinel-ipc -m 0640 config/lab.yaml /etc/sentinel/config.yaml
systemctl daemon-reload
systemd-analyze verify /etc/systemd/system/sentinel-*.service
```

3. Provide two dedicated named network namespaces. The protected one must have just loopback and an active `lab0` veth with `10.77.0.1/24`. Its only peer lives in the second isolated namespace. There must be no gateway, default route or connection to another network. For an empty teaching environment, first confirm both names are unused, then create the pair.

```sh
ip netns list
ip netns add sentinel-course
ip netns add sentinel-peer
ip -n sentinel-course link add lab0 type veth peer name peer0 netns sentinel-peer
ip -n sentinel-course addr add 10.77.0.1/24 dev lab0
ip -n sentinel-peer addr add 10.77.0.2/24 dev peer0
ip -n sentinel-course link set lab0 up
ip -n sentinel-peer link set peer0 up
ip -n sentinel-course route show
ip -n sentinel-peer route show
```

4. Review the policy before starting. The sample excludes the protected host, `10.77.0.254`, network and broadcast. The helper independently verifies topology, root ownership, scope, the table identity and the static rule structure. A topology or exclusion change suspends writes. Keep the old configuration intact through rollback before reconfiguring.
5. Network namespaces do not isolate journal files. The reader explicitly selects [the journal namespace](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html) named `sentinel-course`. SSH coverage needs a trusted lab logging source in that namespace. Without one, expect limited or unavailable coverage. The project leaves existing SSH settings unchanged.

## Explicit start and health checks

Create the enable marker only after verifying isolation. Start the web unit manually for the lesson. It requests the four supporting units. The named namespaces must be provisioned again after a host restart.

```sh
install -o root -g root -m 0600 /dev/null /etc/sentinel/enable-enforcement
systemctl start sentinel-web.service
systemctl status sentinel-web.service sentinel-firewall.service
```

Read `/run/sentinel-web/code` privately as the authorized operator, then sign in at [the local dashboard](http://127.0.0.1:8765). Confirm the **Lab enforcement** badge, sensor states and a recent verified readback before interpreting membership. Use the isolated peer only. The example units do not generate application messages. The disposable `make lab` provides a peer heartbeat if needed for a classroom demonstration.

If the API is unavailable, use local service status and the cleanup procedure below. Preserve `/etc/sentinel/config.yaml`, `/var/lib/sentinel-firewall/identity` and the namespace until cleanup is verified. A service stop by itself leaves kernel timers and persistent membership in the named namespace.

## Rollback

1. When available, use **Blocks** to remove desired blacklist entries and release temporary blocks. Confirm a successful readback. The database can restore desired blacklist entries when enforcement starts again.
2. Prevent restart and stop all writers and producers. Keep the original namespace and policy in place.

```sh
systemctl disable --now sentinel-web.service
rm -f /etc/sentinel/enable-enforcement
systemctl stop sentinel-capture.service sentinel-journal.service sentinel-listeners.service sentinel-firewall.service
systemctl start sentinel-cleanup@dry-run.service
journalctl -b -u sentinel-cleanup@dry-run.service --no-pager -n 10
```

3. Check for the explicit message `Verified owned inet sentinel_course`. A skipped service, missing seal, unknown table or changed structure is a stop condition for removal. Investigate locally. Never flush the global ruleset or adopt unrelated objects.
4. To confirm removal of just the verified table, run the following and check for `Removed owned table`.

```sh
systemctl start sentinel-cleanup@confirm.service
journalctl -b -u sentinel-cleanup@confirm.service --no-pager -n 10
```

5. If the API was unavailable or desired entries remain, archive `/var/lib/sentinel-web` with its SQLite sidecars in a private location while stopped. Start with an empty service state directory before re-enabling if those entries must not be restored. This also resets saved policy and history. Keep the enable marker absent until the new configuration and scope have been reviewed.

## Remove the optional installation

Complete rollback first. For namespaces created solely for this installation, stop any remaining lab applications and confirm no other tasks use them before deleting the pair with `ip netns delete sentinel-peer` and `ip netns delete sentinel-course`.

Remove only the six installed `sentinel-*.service` files listed in this directory, `/etc/sysusers.d/sentinel.conf`, `/etc/sentinel`, `/opt/sentinel` and the dedicated state under `/var/lib/sentinel-web` and `/var/lib/sentinel-firewall`. Review private backups before deleting them. Run `systemctl daemon-reload`. Remove the five dedicated accounts and their unused groups, including `sentinel-ipc`, using the distribution's account management tools after verifying there are no other owners or dependent services. Leave the shared `systemd-journal` group intact.
