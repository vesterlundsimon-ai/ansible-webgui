# Ansible web GUI

A self-hosted web GUI that shows which Rocky Linux 9 and RHEL 8 servers need
attention, patches them in batches, and runs the playbooks in this repository on
them. It runs as Docker containers on one Rocky Linux 9 server.

- [How it works](#how-it-works)
- [Install](#install)
- [Connect a server](#connect-a-server)
- [Patch servers](#patch-servers)
- [Schedule patching](#schedule-patching)
- [Run playbooks](#run-playbooks)
- [Everyday tasks](#everyday-tasks)
- [Back up and restore](#back-up-and-restore)
- [Upgrade and roll back](#upgrade-and-roll-back)
- [Uninstall](#uninstall)
- [Troubleshooting](#troubleshooting)
- [Development](#development)

## How it works

| Container | Job | Can reach your servers |
| --- | --- | --- |
| proxy | HTTPS. The only published port | No |
| web | Pages, login and roles | No |
| scheduler | Queues the checks | No |
| worker | Runs Ansible. The only one with the SSH key | Yes |
| db | PostgreSQL: users, results, job queue | No |

- The worker checks that servers are online every 5 minutes and does a full
  check every 6 hours. Both playbooks are read-only. The full check refreshes
  the dnf metadata cache on each server.
- "Unknown" is never shown as zero. If a server's repositories can't be read,
  the GUI says so.
- Rocky advisory data can lag behind. "None listed" doesn't prove that a server
  is secure, so look at its pending updates and its newest advisory date too.

| Role | Can do |
| --- | --- |
| viewer | See servers, playbooks, and who ran what with which result |
| operator | Viewer rights, start a check, patch servers, run playbooks and read their output |
| admin | Operator rights, approve patch schedules, manage users, see the audit log, unlock servers |

## Install

You need a Rocky Linux 9 server with 2 CPUs, 4 GB of memory and internet access
to download images. Run everything as root.

> **Warning:** installing Docker removes Podman and runc. Use a server that runs
> no Podman containers.

### 1. Install Docker

These steps follow [Docker's instructions for Rocky Linux](https://docs.docker.com/engine/install/rockylinux/).

```bash
dnf -y remove podman runc
dnf -y install dnf-plugins-core git
dnf config-manager --add-repo https://download.docker.com/linux/rocky/docker-ce.repo
dnf -y install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
```

Turn on SELinux separation for containers before Docker starts. Skip this if
`/etc/docker/daemon.json` already exists, and add the setting to it by hand.

```bash
mkdir -p /etc/docker
echo '{"selinux-enabled": true}' > /etc/docker/daemon.json
systemctl enable --now docker
docker info --format '{{.SecurityOptions}}'   # must contain name=selinux
getenforce                                    # must say Enforcing
```

### 2. Get the code and choose settings

```bash
git clone https://github.com/vesterlundsimon-ai/ansible-webgui /opt/ansible-webgui
cd /opt/ansible-webgui
cp .env.example .env
vi .env
```

The repository is private, so git needs access to it, for example with a
[deploy key](https://docs.github.com/en/authentication/connecting-to-github-with-ssh/managing-deploy-keys).
In `.env`:

- Set `LISTEN_IP` to the server's internal IP address. Docker's published ports
  don't follow firewalld's normal zone rules, so this address decides who can
  reach the GUI. Never use `0.0.0.0`.
- Set `TIMEZONE`.
- Leave `DATA_MODE=mock` for now.

### 3. Create the secrets and the service

```bash
# For testing, with a self-signed certificate:
deploy/install.sh

# Or with a certificate from your internal CA. Put the full chain in cert.pem:
deploy/install.sh --cert cert.pem --key key.pem
```

This generates a database password and an SSH key, encrypts them with
`systemd-creds` in `/etc/ansible-webgui/credentials`, and installs
`ansible-webgui.service`. The decrypted files exist only in memory while the
service runs. Root on this server can always read them.

### 4. Build and start

```bash
docker compose build
systemctl enable --now ansible-webgui
docker compose ps
docker compose run --rm web python -m app.cli create-admin YOUR_NAME
```

Open `https://YOUR_LISTEN_IP`. You should see 26 invented servers under a yellow
banner. Sign in and create the other users under **Users**.

## Connect a server

Do this with one test VM first. Nothing connects anywhere while `DATA_MODE=mock`. For
more servers on AWS, see
[Add many servers](#add-many-servers-with-aws-systems-manager) after that.

Run all commands in `/opt/ansible-webgui`. The examples use `web01.example.internal`.

**1. Add the server** to `ansible/inventory/hosts.yml`, in `rocky9` or `rhel8`
and in any other groups you want to filter on. Replace the group's `{}`:

```yaml
    rocky9:
      hosts:
        web01.example.internal:
          ansible_host: 192.0.2.10   # only if the name doesn't resolve
```

**2. Save its SSH host key.** If you set `ansible_host`, use that address here
instead of the name. Then compare the fingerprint with the one shown by
`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the server itself. Stop if
they differ.

```bash
docker compose run --rm -T worker ssh-keyscan -t ed25519 web01.example.internal >> ansible/known_hosts
ssh-keygen -lf ansible/known_hosts
```

**3. Create the GUI's account on the server.** If you log in with a key file, as
on AWS, use [the steps by hand](#create-the-account-by-hand) instead. Otherwise
use an existing login that has sudo. `-k` asks for its SSH password and `-K` for its sudo password.

```bash
docker compose run --rm worker ansible-playbook playbooks/bootstrap.yml \
  -l web01.example.internal -e bootstrap_user=YOUR_LOGIN -k -K
```

This adds a user named `ansible`, its key, and `/etc/sudoers.d/ansible-webgui`.
It changes no SSH settings and no other users, so your own access stays as it
is. The last step proves that the new account works. If it fails, see
[AllowUsers and AllowGroups](#allowusers-and-allowgroups).

**4. Test it, then show real servers in the GUI.**

```bash
docker compose run --rm worker ansible-playbook playbooks/collect.yml -l web01.example.internal
sed -i 's/^DATA_MODE=.*/DATA_MODE=live/' .env
systemctl restart ansible-webgui
```

The mock servers disappear. Commit the changed inventory and `known_hosts`.

### Create the account by hand

On the GUI server, print the GUI's public key. The private key never leaves the
worker container.

```bash
docker compose run --rm -T worker ssh-keygen -y -f /run/secrets/worker/ssh_key
```

Log in to the new server as you normally do, put that line between the quotes,
and run:

```bash
PUBLIC_KEY='ssh-ed25519 AAAA... ansible-webgui'

sudo useradd -m -s /bin/bash ansible
sudo install -d -m 0700 -o ansible -g ansible /home/ansible/.ssh
echo "$PUBLIC_KEY" | sudo tee /home/ansible/.ssh/authorized_keys
sudo chown ansible:ansible /home/ansible/.ssh/authorized_keys
sudo chmod 0600 /home/ansible/.ssh/authorized_keys
sudo restorecon -R /home/ansible/.ssh
echo 'ansible ALL=(ALL) NOPASSWD: ALL' | sudo tee /etc/sudoers.d/ansible-webgui
sudo chmod 0440 /etc/sudoers.d/ansible-webgui
sudo visudo -cf /etc/sudoers.d/ansible-webgui
```

Then continue with step 4.

### Add many servers with AWS Systems Manager

For servers that are listed in **Systems Manager > Fleet Manager**. AWS runs one script
on all of them as root, so you don't need an SSH login. The GUI server gets no AWS access.
Do one server first, then a few test servers, then the rest.

> **Warning:** the script gives the GUI's key full root access to every server you select.

Each server needs a security group that allows port 22 from the GUI server. Nothing
else has to be opened.

**1. Print the script** on the GUI server, and copy all of it:

```bash
cd /opt/ansible-webgui
deploy/add-servers.sh script
# If SSH only allows one group on some servers, for example infra:
deploy/add-servers.sh script --ssh-group infra
```

It contains the GUI's public key and no secrets. With `--ssh-group`, the account joins
that group only on servers where SSH requires it. Check first that the group gives no
rights elsewhere that you don't want it to have.

**2. Run it in AWS.** Open **Systems Manager > Run Command > Run command**.

- Command document: `AWS-RunShellScript`. Paste the script into **Commands**.
- Targets: choose the servers by hand, or by tag.
- Rate control: concurrency 5, error threshold 3.
- Note the command ID.

The script checks the server first, and changes nothing if something is in the way. It
is safe to run again.

**3. Collect the output.** Open AWS CloudShell in the same region, and put in your
command ID:

```bash
ID=11111111-2222-3333-4444-555555555555
aws ssm list-command-invocations --command-id $ID --details \
  --query 'CommandInvocations[].CommandPlugins[].[Output]' --output text | grep WEBGUI
# Servers that AWS could not reach print nothing. This shows them:
aws ssm list-command-invocations --command-id $ID \
  --query 'CommandInvocations[].[InstanceId,StatusDetails]' --output text
```

You get one line for each server, with its name, address, system and SSH host key. The
key comes through AWS and not over SSH, so you don't have to compare fingerprints.

**4. Import it.** On the GUI server, run `cat > /root/servers.txt`, paste the lines, and
press Enter and Ctrl+D. To use another name in the GUI, change the word after `ok`. Then:

```bash
deploy/add-servers.sh import /root/servers.txt
# To also put these servers in other groups that exist in hosts.yml:
deploy/add-servers.sh import /root/servers.txt --group web
```

It connects to each new server and adds only the ones that work to `hosts.yml` and
`known_hosts`. It lists the others with the reason. Fix those and import the same file
again: servers that are already there are skipped. A copy of the old files is saved in
`/var/backups/ansible-webgui`. Commit the changed files.

To go back, copy the saved files over the new ones with `cp`, and remove the account from
the servers as described under [Undo it](#undo-it). You can send those commands with Run
Command too.

### AllowUsers and AllowGroups

If the SSH configuration limits who may log in, a correct key is still refused.
Check it on the server:

```bash
sudo sshd -T | grep -iE '^(allow|deny)(users|groups)'
```

If you see `allowgroups infra`, for example, add the account to that group. Check
first that the group gives no other rights you don't want it to have:

```bash
sudo usermod -aG infra ansible
```

### Undo it

Remove the server from the inventory, then run this on
the server itself:

```bash
rm /etc/sudoers.d/ansible-webgui
userdel -r ansible
```

## Patch servers

> **Warning:** updates restart services, and a reboot takes a server offline for a
> few minutes. Take a snapshot first. The GUI can't undo updates.

1. Open **Patch**, tick servers or groups, and choose all updates or security
   updates only, and whether servers may reboot.
2. Read the preview. It lists the exact packages, reboots and warnings for each
   server, and the servers that are left out, with the reason. Nothing is
   installed yet.
3. Tick the box and confirm within 15 minutes.

Start with one test server. What happens on each server:

1. Stop if a required service is already down, or if there is too little free disk
   space. This includes `/boot` when a new kernel is coming.
2. Install the updates with dnf.
3. Reboot, only if a package such as the kernel, glibc or systemd was updated after
   the last boot, and only if you allowed it.
4. Check that all services that ran before run again. It waits up to 5 minutes.

One server goes first, alone. The rest follow in batches of the size you choose. If
a server fails, the others in its batch are finished and the rest are not touched.
**Stop after this batch** does the same. An update is never stopped halfway.

Good to know:

- **"All updates" can move a server to a newer minor release**, for example from RHEL
  8.8 to 8.10. The preview warns about it. To stay on a release, set it with
  `subscription-manager release --set` on that server first.
- "Security updates only" depends on the advisories in the repositories, which can
  be incomplete.
- If a repository changes after the preview, slightly newer packages can be
  installed. The output shows what was done.
- To keep a package back, use `excludepkgs` in `/etc/dnf/dnf.conf` on the server.
- If a run is interrupted, only the servers it was working on stay locked. See
  [Interrupted runs](#interrupted-runs).

Settings are in `ansible/inventory/group_vars/all/main.yml`. You can change them for
a group or a server in `group_vars/GROUP/main.yml` or `host_vars/SERVER.yml`, next to
`hosts.yml`:

| Setting | Default | Meaning |
| --- | --- | --- |
| `patch_required_services` | none | Must run after patching, such as `httpd.service` |
| `patch_ignored_services` | none | May be down after patching |
| `patch_min_free_mb` | 1024 | Free space needed on `/`, `/usr` and `/var` |
| `patch_min_free_boot_mb` | 200 | Free space needed on `/boot` for a new kernel |
| `patch_reboot_timeout` | 900 | Seconds a server may take to come back |

If a server has problems after patching, log in and look at `systemctl --failed`,
`journalctl -b -p err` and `dnf history`. To go back, restore the snapshot. After a
bad kernel, choose the previous one in the boot menu. `dnf history undo last` can
work for small updates, but the old packages are often gone from the repositories.

## Schedule patching

Set `TIMEZONE` in `.env` first, for example `TIMEZONE=Europe/Berlin`, and restart the
GUI. All times follow it, also when the clocks change. The pages show which time zone
is used.

**Once:** under **Patch**, choose **Start later** and set a time within 7 days. The time is
filled in below the preview, where you can still change it. Nothing is planned until you
confirm the exact servers there. If anything in `ansible/` changes
before the start, nothing is run and the job is marked as failed.

**Repeating:** an admin makes a schedule under **Schedules** and approves its exact
servers and dates. After that it runs without anyone confirming. Use it for test
servers first.

- Every run makes a new preview and installs what is available then.
- By default, a server that would move to a newer minor release is left out.
- After a failed or interrupted run the schedule pauses. An admin has to resume it.
- It also pauses when the admin who approved it is disabled or loses that role.
- A schedule can't be edited. Make a new one and delete the old one.

Both kinds have the same safety checks as patching by hand, and a window: after the
number of hours you choose, no new batch starts. A batch that is already running is
finished. If the GUI was down during the whole window, that run is skipped.

Nobody gets a message when a run fails, so look at **History** the next morning.

## Run playbooks

1. Open **Playbooks** and choose one.
2. Tick groups, servers or both. Start with one server in **check mode**.
3. Read the list of exact servers and confirm it. Only the person who asked for
   the run can confirm it, within 15 minutes.
4. Follow the output. **History** keeps who ran what, when, on which servers and
   the result, for `HISTORY_DAYS`.

Good to know:

- Only playbooks in `ansible/playbooks` can run. The GUI accepts no commands,
  variables or tags.
- If any file in `ansible/` changes between your request and the start of the
  run, nothing is run and you have to ask again.
- Two runs never work on the same server at once. The later one waits. Runs on
  different servers go in parallel, up to `PARALLEL_RUNS`.
- **Check mode depends on the playbook.** `command` and `shell` tasks are usually
  skipped, so later tasks may fail or show too little. Tasks with
  `check_mode: false` run for real, and the GUI warns about those it finds.
- The server list limits which servers a play targets. A task that uses
  `delegate_to` can still touch another server, so review such playbooks.
- **Stop this run** ends Ansible at once. Changes already made stay, and a command
  that had started on a server may continue there.
- Known secrets, such as the vault password, are masked in the output. Values that
  a playbook decrypts are not known to the GUI, so set `no_log: true` on tasks
  that use them.

### Add a playbook

Put it in `ansible/playbooks`, commit it, and it appears within a few minutes. The
name of the first play becomes the title, and the comment at the top the
description.

- Playbooks with `vars_prompt` can't run in the GUI.
- The comment `# webgui: hidden` keeps a playbook out of the GUI.
- Only modules that come with ansible-core are installed. If you need a
  collection, it has to be added to the worker image.

| Included | What it does | Check mode |
| --- | --- | --- |
| `ping.yml` | Tests the connection | Same as a real run |
| `disk-space.yml` | Fails on servers with a file system over 90% full | Same as a real run |
| `time-sync.yml` | Installs and starts chrony | Skips the last test |

To undo `time-sync.yml` on a server where chrony wasn't installed before, run
`dnf remove chrony` there.

### Interrupted runs

If the worker stops during a real run, nobody knows how far it got. The run is
marked **Interrupted** and its servers stay locked, so that no other run starts on
them. Look at the output, check the servers, then let an admin unlock them
on the job's page. The run is never started again by itself.

Avoid this by checking **History** for running jobs before you restart or upgrade
the GUI.

## Everyday tasks

| Task | Command, in `/opt/ansible-webgui` |
| --- | --- |
| See what is running | `docker compose ps` |
| Read the logs | `docker compose logs --tail 100 worker` |
| Restart | `systemctl restart ansible-webgui` |
| Reset a lost admin password | `docker compose run --rm web python -m app.cli create-admin NAME` |
| Replace the certificate | `deploy/install.sh --cert cert.pem --key key.pem`, then restart |
| Add an Ansible Vault password | `deploy/install.sh --vault-password-file FILE`, then restart and delete FILE |

Inventory changes are picked up by the next check. No restart is needed.

Update the GUI's own server by hand. The GUI leaves it out of patching, because a
reboot would stop its own job.

## Back up and restore

Back up the database every day, and copy the file to another machine:

```bash
mkdir -p -m 0700 /var/backups/ansible-webgui
docker compose exec -T db pg_dump -U webgui -Fc webgui \
  > /var/backups/ansible-webgui/$(date +%F).dump
```

The backup holds usernames, password hashes and server details, so keep it
private. The inventory and playbooks are in git. Also keep a copy of `.env`.

The files in `/etc/ansible-webgui/credentials` can only be decrypted on the server
that made them, so a copy is useless elsewhere. On a new server, let
`deploy/install.sh` create new ones and run `bootstrap.yml` again for each server.

To restore. **This replaces everything in the current database:**

```bash
docker compose stop web worker scheduler
docker compose exec -T db pg_restore -U webgui -d webgui --clean --if-exists \
  --no-owner --single-transaction < /var/backups/ansible-webgui/2026-01-31.dump
systemctl restart ansible-webgui
```

## Upgrade and roll back

The GUI is unavailable for about a minute. Your servers are not affected, but a
playbook that is running gets interrupted. Check **History** first.

```bash
# Make a backup first, as described above.
git rev-parse HEAD                  # note this for a rollback
git pull
docker compose build --pull
docker compose pull db proxy
deploy/install.sh                   # keeps your secrets, updates the service
systemctl restart ansible-webgui
docker compose ps
```

`git pull` keeps your changes to the inventory, `known_hosts` and `.env`. If it
reports a conflict, nothing has changed yet.

To roll back, restore the backup made with the old version. **You lose what
happened after that backup:**

```bash
docker compose stop proxy web worker scheduler
docker compose exec -T db dropdb -U webgui --force webgui
docker compose exec -T db createdb -U webgui webgui
docker compose exec -T db pg_restore -U webgui -d webgui \
  --no-owner --single-transaction < /var/backups/ansible-webgui/2026-01-31.dump
git checkout OLD_COMMIT
docker compose build
systemctl restart ansible-webgui
```

Do these with care:

- **PostgreSQL:** version 17 is fixed in `compose.yaml`. A newer major version
  can't read the old files. Make a backup, remove the volume and restore.
- **ansible-core:** 2.16 is the newest version that supports RHEL 8's Python.
  Change it in `gui/pyproject.toml` only when your last RHEL 8 server is gone.

## Uninstall

**This deletes the database and the SSH key for good.**

```bash
systemctl disable --now ansible-webgui
docker compose down --volumes
rm -r /etc/ansible-webgui /etc/systemd/system/ansible-webgui.service \
  /usr/local/libexec/ansible-webgui-place-secrets
systemctl daemon-reload
```

## Troubleshooting

| What you see | What to check |
| --- | --- |
| The service doesn't start | `journalctl -u ansible-webgui -n 50` |
| "No such file or directory: /run/secrets/…" | The secrets exist only while the service runs. Use `systemctl start ansible-webgui`, not `docker compose up` |
| "Permission denied" in a container | `ausearch -m AVC -ts recent`. Don't turn SELinux off |
| An edited file in `ansible/` can't be read | `systemctl restart ansible-webgui` sets the SELinux labels again. Moving a file in with `mv` keeps its old label, `cp` doesn't |
| "Host key verification failed" | The host key is missing from `ansible/known_hosts` or has changed. Find out why before you replace it |
| "No dnf repositories are enabled" | On RHEL, run `subscription-manager status` on that server |
| "Checks have stopped running" | `docker compose logs worker scheduler` |

## Development

You need Python 3.12, [uv](https://docs.astral.sh/uv/) and Docker. The tests delete
everything in the test database, so they refuse a database without "test" in its name.

```bash
uv venv -p 3.12 .venv && uv pip install -p .venv -e 'gui[worker,dev]'
docker run -d --rm --name webgui-test -e POSTGRES_PASSWORD=test \
  -e POSTGRES_DB=webgui_test -p 127.0.0.1:5432:5432 postgres:17
source .venv/bin/activate
cd gui && pytest && ruff check .
```

After a change in `app/models.py`, create a migration with
`alembic revision --autogenerate`. After a change in `pyproject.toml`, run
`gui/lock.sh`.

| Path | Contents |
| --- | --- |
| `ansible/` | Inventory, playbooks and the read-only `node_status` module |
| `gui/app/` | The application. `web.py` serves pages, `worker.py` runs jobs |
| `gui/tests/` | Tests |
| `deploy/` | HTTPS configuration, installer and secret handling |
