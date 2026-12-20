#!/bin/bash
# Helpers for the TunnelCert entries in a BackupPC host config (<host>.pl).
#
# Format:
#   # TunnelCert:sha256:<64 hex>            full fingerprint, a Perl comment line at the top
#                                            (BackupPC keeps comment lines when the web
#                                            editor rewrites the file; the UI never shows them)
#   $Conf{ClientComment} = '... TunnelCert:<8 hex> ...';
#                                            short checksum (CRC32 of the full fingerprint
#                                            text), visible in the web UI
#
# Source this file; it defines functions only.

# tunnelcert_checksum <sha256:hex>  -> prints 8 lowercase hex digits (CRC32/IEEE)
tunnelcert_checksum() {
    local fp
    fp=$(printf '%s' "$1" | tr 'A-F' 'a-f')
    # gzip's trailer holds CRC32 (little endian) followed by the input size
    printf '%s' "$fp" | gzip -c | tail -c 8 | head -c 4 | od -An -tu1 \
        | awk '{ printf "%02x%02x%02x%02x\n", $4, $3, $2, $1 }'
}

# tunnelcert_set <host.pl> <sha256:hex>
# Writes the fingerprint line at the top of the file and the checksum into
# ClientComment, replacing any earlier TunnelCert entries (both formats).
tunnelcert_set() {
    local file="$1" fp sum
    fp=$(printf '%s' "$2" | tr 'A-F' 'a-f')
    if ! [[ "$fp" =~ ^sha256:[0-9a-f]{64}$ ]]; then
        echo "tunnelcert_set: invalid fingerprint: $2" >&2
        return 1
    fi
    # Refuse symlinks and non-regular files: this runs as root on a file in a
    # directory the backuppc user can write to.
    if [ -L "$file" ] || [ ! -f "$file" ]; then
        echo "tunnelcert_set: $file is missing, a symlink or not a regular file" >&2
        return 1
    fi
    sum=$(tunnelcert_checksum "$fp")
    # Edit into a temp file and copy the content back, so the host config keeps
    # its inode, owner (backuppc) and mode; perl -i would leave a root-owned file.
    local tmp
    tmp=$(mktemp) || return 1
    FP="$fp" SUM="$sum" perl -0777 -pe '
        my ($fp, $sum) = ($ENV{FP}, $ENV{SUM});
        s/^[ \t]*#[ \t]*TunnelCert:.*\n//mg;
        if (/^\$Conf\{ClientComment\}/m) {
            # replace an existing TunnelCert (full or short) inside ClientComment, else append one
            unless (s/^(\$Conf\{ClientComment\}[^\n]*?)TunnelCert:(?:sha256:)?[0-9a-fA-F]+/${1}TunnelCert:$sum/m) {
                s/^(\$Conf\{ClientComment\}\s*=\s*([\x27"]))(.*?)(\2\s*;)/$1 . ($3 eq "" ? "" : "$3 ") . "TunnelCert:$sum" . $4/me
                    or die "cannot parse \$Conf{ClientComment}\n";
            }
        } else {
            $_ .= "\$Conf{ClientComment} = \x27TunnelCert:$sum\x27;\n";
        }
        $_ = "# TunnelCert:$fp\n" . $_;
    ' "$file" > "$tmp" || { rm -f "$tmp"; return 1; }
    cat "$tmp" > "$file" || { rm -f "$tmp"; return 1; }
    rm -f "$tmp"
    # verify
    if [ "$(grep -c "^# TunnelCert:$fp\$" "$file")" != 1 ] \
        || ! grep -q "^\$Conf{ClientComment}.*TunnelCert:$sum" "$file"; then
        echo "tunnelcert_set: verification failed for $file" >&2
        return 1
    fi
}
