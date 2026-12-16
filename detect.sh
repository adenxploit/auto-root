#!/bin/bash
# detect.sh - deteksi lingkungan target, output JSON

KVER=$(uname -r)
KMAJ=$(echo "$KVER" | cut -d. -f1)
KMIN=$(echo "$KVER" | cut -d. -f2)
KPATCH=$(echo "$KVER" | cut -d. -f3 | cut -d- -f1)

USERN=$(sysctl -n kernel.unprivileged_userns_clone 2>/dev/null || echo "na")
MMAP=$(sysctl -n vm.mmap_min_addr 2>/dev/null || echo "na")
PKEXEC=0
[ -u /usr/bin/pkexec ] 2>/dev/null && PKEXEC=1
ALGIF=$(lsmod 2>/dev/null | grep -c algif_aead)
NFT=$(lsmod 2>/dev/null | grep -c nf_tables)
SUID=$(find / -perm -4000 -type f 2>/dev/null | tr '\n' ',' | sed 's/,$//')

cat <<EOF
{
  "kernel": "$KVER",
  "kernel_major": $KMAJ,
  "kernel_minor": $KMIN,
  "kernel_patch": $KPATCH,
  "userns": "$USERN",
  "mmap_min_addr": "$MMAP",
  "pkexec_suid": $PKEXEC,
  "algif_aead": $ALGIF,
  "nf_tables": $NFT,
  "suid": "$SUID"
}
EOF
