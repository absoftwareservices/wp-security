# Host hardening

Do these on the VM once, before the first deploy. They reduce exposure; none of them is a guarantee.
Written for Debian or Ubuntu. Commands are for you to run on the host, as the deploy user with sudo.

## Choose and separate the hosting account

- Pick a provider whose acceptable-use policy allows HTTP-level analysis of public websites. The
  scans are ordinary requests with an honest User-Agent, but check the policy BEFORE buying or
  launching (spec 4.9). For Google Cloud this is an open owner item (`gcp.md`, step 8).
- Keep the account and project separate from other company infrastructure. The service holds no
  credentials for other company systems (one optional exception, the lead token, in `gcp.md`).

## Users and SSH

- Create a non-root deploy user (for example `deploy`) with sudo; do the deploy and operations as
  that user.
- `/etc/ssh/sshd_config.d/10-wp-audit.conf`:

  ```
  PermitRootLogin no
  PasswordAuthentication no
  KbdInteractiveAuthentication no
  PubkeyAuthentication yes
  AllowUsers deploy
  ```

  Reload with `sudo systemctl reload ssh`. Test a second session before closing the first.
- On GCP, reach SSH only through IAP (`gcp.md`, step 2). The host firewall allows port 22 only from
  the IAP range.

## Automatic updates

```sh
sudo apt-get install -y unattended-upgrades apt-listchanges
sudo dpkg-reconfigure -plow unattended-upgrades
```

Keep security origins enabled. Decide whether `Automatic-Reboot` is acceptable at a fixed quiet hour
(containers restart with `restart: unless-stopped`). Docker Engine and the container base images are
updated by you at each release, not by this: see `RUNBOOK.md`, "Update".

## Brute-force protection

Install `fail2ban` with the `sshd` jail. If SSH is only reachable through IAP, it sees only Google's
addresses and does little; keep it anyway, or rely on the provider's equivalent protections.

```sh
sudo apt-get install -y fail2ban
```

## Time sync

The cloud metadata server is the usual time source on GCP, and the firewall blocks it. Use chrony
with public servers, which the firewall allows (udp 123):

```
# /etc/chrony/chrony.conf (replace the existing server/pool lines)
pool time.cloudflare.com iburst
pool pool.ntp.org iburst
```

`sudo systemctl restart chrony`, then `chronyc tracking` should show a small offset. Accurate time
matters: report expiry, the 3 day stale-data alert and TLS validity all depend on it.

## DNS on the host

The metadata server is the default resolver on GCP and is blocked, so set resolvers that match the
firewall's `RESOLVERS` set (`1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `8.8.4.4`):

```
# /etc/systemd/resolved.conf.d/wp-audit.conf
[Resolve]
DNS=1.1.1.1 8.8.8.8
FallbackDNS=1.0.0.1 8.8.4.4
```

`sudo systemctl restart systemd-resolved`, then `resolvectl query example.com`.

## Firewall

Install nftables, review `host/firewall.nft`, validate it, then load it (`RUNBOOK.md`, "First deploy").
If you change the compose network's bridge name or subnet, change the same values in the firewall file.

## Disk-full alert

The data volume holds the database, 7 daily backups and the vulnerability snapshot. A full disk stops
the service. Set a Cloud Monitoring alert (or provider equivalent) for disk use above 80 percent,
which needs the Ops Agent on GCP (it needs the metadata server; see the mode B note in `gcp.md`), or
run a cron check you can see:

```
0 * * * * [ "$(df --output=pcent /var/lib/docker | tail -1 | tr -dc 0-9)" -lt 85 ] || logger -p user.crit "wp-audit: disk over 85 percent"
```

and make sure that line reaches someone (a log alert, or a mail/webhook command you add).
Also set a Docker log rotation default (the compose file already sets `max-size` and `max-file` per service).

## Docker

Install Docker Engine from Docker's own apt repository. Do not add the deploy user to the `docker`
group on a shared machine without thinking: that group is root-equivalent. Use `sudo docker`.
Do not expose the Docker API on a network port.
