#!/bin/sh
# Creates the GUI's account on a server. Don't run this file itself: print a copy that
# has the GUI's public key in it with "deploy/add-servers.sh script", and run that copy
# as root on the server, for example with AWS Systems Manager. See README.md.
#
# It looks at everything first, and changes nothing if something is in the way. It adds
# one user, one line in that user's authorized_keys and one sudoers file. It doesn't
# change the SSH settings or other users. Safe to run again.
#
# The one line that it prints, "WEBGUI ok ..." or "WEBGUI failed ...", is what
# "deploy/add-servers.sh import" reads. AWS cuts off output after 2500 characters.

# Everything is in functions, so half a copy of this script does nothing at all.
set -euf
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
account=ansible
public_key=''
ssh_group=''

fail() {
    echo "WEBGUI failed $name $*"
    trap - EXIT
    exit 1
}

# matches NAME PATTERN... understands * and ?, and ignores the host in user@host.
matches() {
    wanted=$1
    shift
    for pattern in "$@"; do
        # shellcheck disable=SC2254 # these are meant to be patterns
        case $wanted in ${pattern%%@*}) return 0 ;; esac
    done
    return 1
}

setting() { # NAME: the values from the SSH server's settings, which may be on many lines
    echo "$sshd" | awk -v name="$1" '
        tolower($1) == name { for (i = 2; i <= NF; i++) { out = out sep $i; sep = " " } }
        END { print out }'
}

check() {
    [ "$(id -u)" -eq 0 ] || fail "This has to run as root."
    [ -n "$public_key" ] || fail "There is no public key in this script. Print it with add-servers.sh."

    # shellcheck disable=SC1091
    os=$(. /etc/os-release && echo "$ID${VERSION_ID%%.*}")
    case $os in rocky9 | rhel8) ;; *) fail "This is $os. Only rocky9 and rhel8 are supported." ;; esac
    if [ "$(cat /proc/sys/crypto/fips_enabled 2>/dev/null || echo 0)" = 1 ]; then
        fail "FIPS mode is on, and it doesn't accept the GUI's ed25519 key."
    fi
    for tool in sudo visudo sshd; do
        command -v "$tool" >/dev/null || fail "$tool is not installed."
    done

    sshd=$("$(command -v sshd)" -T) || fail "The SSH server's settings can't be read."
    port=$(setting port | awk '{ print $1 }')
    host_key=/etc/ssh/ssh_host_ed25519_key
    # shellcheck disable=SC2046
    matches "$host_key" $(setting hostkey) && [ -r "$host_key.pub" ] ||
        fail "The SSH server doesn't use $host_key."
    # shellcheck disable=SC2046
    matches yes $(setting pubkeyauthentication) || fail "SSH doesn't accept keys (PubkeyAuthentication)."
    case " $(setting authorizedkeysfile) " in
        *" .ssh/authorized_keys "* | *" %h/.ssh/authorized_keys "*) ;;
        *) fail "SSH doesn't read .ssh/authorized_keys (AuthorizedKeysFile)." ;;
    esac

    groups=$account
    if id "$account" >/dev/null 2>&1; then
        case $(getent passwd "$account" | cut -d: -f5) in
            "Ansible web GUI"*) ;;
            *) [ -e "/etc/sudoers.d/$account-webgui" ] ||
                fail "There already is an account named $account that isn't the GUI's. Nothing was changed." ;;
        esac
        groups=$(id -nG "$account")
    fi
    check_ssh_access
}

check_ssh_access() {
    denied_users=$(setting denyusers)
    denied_groups=$(setting denygroups)
    allowed_users=$(setting allowusers)
    allowed_groups=$(setting allowgroups)
    join=''
    # shellcheck disable=SC2086 # every list has to be split into words
    {
        if matches "$account" $denied_users; then fail "SSH refuses $account (DenyUsers)."; fi
        for group in $groups; do
            if matches "$group" $denied_groups; then fail "SSH refuses the group $group (DenyGroups)."; fi
        done
        if [ -n "$allowed_users" ]; then
            matches "$account" $allowed_users || fail "Only these users may use SSH (AllowUsers): $allowed_users"
        fi
        [ -n "$allowed_groups" ] || return 0
        for group in $groups; do
            if matches "$group" $allowed_groups; then return 0; fi
        done
        if [ -z "$ssh_group" ]; then
            fail "Only these groups may use SSH: $allowed_groups. Print the script with --ssh-group."
        fi
        matches "$ssh_group" $allowed_groups ||
            fail "Only these groups may use SSH: $allowed_groups. $ssh_group is not one of them."
        getent group "$ssh_group" >/dev/null || fail "The group $ssh_group doesn't exist."
    }
    join=$ssh_group
}

change() {
    step="create the account"
    id "$account" >/dev/null 2>&1 || useradd -m -s /bin/bash -c "Ansible web GUI" "$account"
    # The account has no password, so a maximum password age must not lock it later.
    chage -m 0 -M -1 -I -1 -E -1 "$account"
    if [ -n "$join" ]; then
        step="add the account to the group $join"
        usermod -aG "$join" "$account"
        # shellcheck disable=SC2046
        matches "$join" $(id -nG "$account") || fail "The account could not be added to the group $join."
    fi

    step="save the key"
    home=$(getent passwd "$account" | cut -d: -f6)
    main_group=$(id -gn "$account")
    keys=$home/.ssh/authorized_keys
    install -d -m 0700 -o "$account" -g "$main_group" "$home/.ssh"
    # Without the comment behind the key, which may differ.
    if ! grep -qsF "$(echo "$public_key" | cut -d' ' -f1,2)" "$keys"; then
        # A last line without a line break would otherwise join the new key.
        if [ -s "$keys" ] && [ -n "$(tail -c 1 "$keys")" ]; then echo >>"$keys"; fi
        echo "$public_key" >>"$keys"
    fi
    chown "$account:$main_group" "$keys"
    chmod 0600 "$keys"
    if command -v selinuxenabled >/dev/null && selinuxenabled; then
        step="set the SELinux labels"
        restorecon -R "$home/.ssh"
    fi

    step="allow sudo"
    rule=$(mktemp)
    echo "$account ALL=(ALL) NOPASSWD: ALL" >"$rule"
    visudo -cqf "$rule"
    install -m 0440 -o root -g root "$rule" "/etc/sudoers.d/$account-webgui"
    rm -f "$rule"
    if command -v selinuxenabled >/dev/null && selinuxenabled; then
        restorecon "/etc/sudoers.d/$account-webgui"
    fi
    step="use sudo with the account"
    runuser -u "$account" -- sudo -n true
}

main() {
    name=$(hostname -s | tr '[:upper:]' '[:lower:]')
    step="check the server"
    trap 'echo "WEBGUI failed $name It could not $step. The error is in the output on AWS."' EXIT
    check
    # The address that the server uses itself. This only reads the routes, it sends nothing.
    address=$(ip -4 route get 192.0.2.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')
    [ -n "$address" ] || fail "The server's IPv4 address can't be determined."
    change
    trap - EXIT
    echo "WEBGUI ok $name $address $port $os $(cut -d' ' -f2 "$host_key.pub")"
}

main
