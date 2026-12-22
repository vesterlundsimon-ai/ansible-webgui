#!/bin/bash
# Copies decrypted secrets into one folder per container, readable only by that
# container's user. Usage: place-secrets.sh SOURCE_DIR TARGET_DIR (as root)
set -euo pipefail
source_dir=$1
target_dir=$2
app_user=10001 postgres_user=999 nginx_user=101

place() { # SOURCE_NAME TARGET_PATH USER
    install -D -m 0400 -o "$3" -g "$3" "$source_dir/$1" "$target_dir/$2"
}

umask 077
mkdir -p "$target_dir"
for folder in app:$app_user worker:$app_user db:$postgres_user tls:$nginx_user; do
    install -d -m 0500 -o "${folder#*:}" -g "${folder#*:}" "$target_dir/${folder%:*}"
done

place db_password app/db_password $app_user
place db_password db/password $postgres_user
place ssh_key worker/ssh_key $app_user
if [[ -e $source_dir/vault_password ]]; then
    place vault_password worker/vault_password $app_user
fi
place tls_cert tls/cert.pem $nginx_user
place tls_key tls/key.pem $nginx_user
