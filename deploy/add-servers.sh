#!/bin/bash
# Adds many servers at once. See "Add many servers with AWS Systems Manager" in README.md.
#
# Usage: deploy/add-servers.sh script [--ssh-group GROUP]
#            prints the script that sets up the account, to run on the servers
#        deploy/add-servers.sh import FILE [--group GROUP]...
#            reads what the script printed, tests each server and adds it to the inventory
set -euo pipefail

usage() { sed -n '4,7p' "$0"; exit 2; }
fail() { echo "Error: $*" >&2; exit 1; }

action=${1:-}
[[ $action == script || $action == import ]] || usage
shift
cd "$(dirname "$0")/.."
worker=(docker compose run --rm --no-deps -T worker)

if [[ $action == script ]]; then
    group=''
    if (($#)); then
        [[ $# -eq 2 && $1 == --ssh-group ]] || usage
        group=$2
    fi
    # The key and the group become part of a script that runs as root on every server.
    [[ $group =~ ^[A-Za-z0-9._-]*$ ]] || fail "$group is not a valid group name"
    key=$("${worker[@]}" ssh-keygen -y -f /run/secrets/worker/ssh_key </dev/null) ||
        fail "the public key could not be read. Is ansible-webgui running?"
    [[ $key =~ ^ssh-ed25519\ [A-Za-z0-9+/=]+(\ [A-Za-z0-9@._-]+)?$ ]] || fail "unexpected public key: $key"
    sed -e "s|^public_key=''\$|public_key='$key'|" -e "s|^ssh_group=''\$|ssh_group='$group'|" \
        -e '2,/^$/d' deploy/setup-server.sh
    exit
fi

file=${1:-}
[[ -n $file ]] || usage
shift
[[ -r $file ]] || fail "can't read $file"
[[ $EUID -eq 0 ]] || fail "run this as root"
hosts=ansible/inventory/hosts.yml
known=ansible/known_hosts

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# The container only reads the ansible folder. It sends back the two new files.
"${worker[@]}" python -m app.add_servers "$@" <"$file" >"$work/new.tar" || exit 1
tar -xf "$work/new.tar" -C "$work" hosts.yml known_hosts

backup=/var/backups/ansible-webgui/inventory-$(date +%F-%H%M%S)
install -d -m 0700 "$backup"
cp -p "$hosts" "$known" "$backup/"
# "cat" keeps the owner, the mode and the SELinux label. The keys go first, so the GUI
# never sees a server without its key.
cat "$work/known_hosts" >"$known"
cat "$work/hosts.yml" >"$hosts"
diff -u "$backup/hosts.yml" "$hosts" || true
echo
echo "Saved. They appear in the GUI within a few minutes. The old files are in $backup."
