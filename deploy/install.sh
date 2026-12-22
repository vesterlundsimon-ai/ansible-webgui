#!/bin/bash
# Creates the secrets, encrypts them for this server and installs the systemd
# service. Safe to run again: it never replaces a secret that already exists,
# except the certificate when you give --cert and --key.
#
# Usage: deploy/install.sh [--cert FILE --key FILE] [--vault-password-file FILE]
# Without --cert it creates a self-signed certificate, for testing.
set -euo pipefail

cert='' key='' vault=''
while (($#)); do
    case $1 in
        --cert) cert=$2 ;;
        --key) key=$2 ;;
        --vault-password-file) vault=$2 ;;
        *) sed -n '2,8p' "$0"; exit 2 ;;
    esac
    shift 2
done

fail() { echo "Error: $*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || fail "run this as root"
[[ -n $cert && -n $key || -z $cert && -z $key ]] || fail "give both --cert and --key"
for file in $cert $key $vault; do [[ -r $file ]] || fail "can't read $file"; done
for tool in docker systemd-creds openssl ssh-keygen; do
    command -v "$tool" >/dev/null || fail "$tool is not installed"
done
docker compose version >/dev/null || fail "the Docker Compose plugin is not installed"

app_dir=$(cd "$(dirname "$0")/.." && pwd)
store=/etc/ansible-webgui/credentials
unit=/etc/systemd/system/ansible-webgui.service
helper=/usr/local/libexec/ansible-webgui-place-secrets

install -d -m 0700 /etc/ansible-webgui "$store"
work=$(mktemp -d /dev/shm/ansible-webgui.XXXXXX) # in memory, never on disk
trap 'rm -rf "$work"' EXIT

encrypt() { # NAME FILE
    systemd-creds encrypt --name="$1" "$2" "$store/$1.cred.new"
    mv "$store/$1.cred.new" "$store/$1.cred"
    echo "Saved $1"
}

if [[ ! -e $store/db_password.cred ]]; then
    openssl rand -hex 32 >"$work/db_password"
    encrypt db_password "$work/db_password"
fi
if [[ ! -e $store/ssh_key.cred ]]; then
    ssh-keygen -q -t ed25519 -N '' -C ansible-webgui -f "$work/ssh_key"
    encrypt ssh_key "$work/ssh_key"
fi
if [[ -n $vault ]]; then
    encrypt vault_password "$vault"
fi
if [[ -n $cert ]]; then
    encrypt tls_cert "$cert"
    encrypt tls_key "$key"
elif [[ ! -e $store/tls_cert.cred ]]; then
    name=$(hostname -f)
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 \
        -subj "/CN=$name" -addext "subjectAltName=DNS:$name,DNS:localhost,IP:127.0.0.1" \
        -keyout "$work/tls_key" -out "$work/tls_cert" 2>/dev/null
    encrypt tls_cert "$work/tls_cert"
    encrypt tls_key "$work/tls_key"
    echo "Created a self-signed certificate for $name. Browsers will warn about it."
fi

# The worker reads these files as an unprivileged user. They hold no secrets.
chmod -R o+rX "$app_dir/ansible"

install -D -m 0755 "$app_dir/deploy/place-secrets.sh" "$helper"
if command -v restorecon >/dev/null; then restorecon "$helper"; fi

{
    cat <<UNIT
[Unit]
Description=Ansible web GUI
Requires=docker.service
After=docker.service network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
WorkingDirectory=$app_dir
RuntimeDirectory=ansible-webgui
RuntimeDirectoryMode=0700
UNIT
    for file in "$store"/*.cred; do
        echo "LoadCredentialEncrypted=$(basename "$file" .cred):$file"
    done
    cat <<UNIT
ExecStartPre=$helper \${CREDENTIALS_DIRECTORY} /run/ansible-webgui
ExecStart=/usr/bin/docker compose up --detach --remove-orphans
ExecStop=/usr/bin/docker compose down
TimeoutStartSec=300

[Install]
WantedBy=multi-user.target
UNIT
} >"$unit"
systemctl daemon-reload
echo "Installed $unit"
