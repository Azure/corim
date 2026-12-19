#!/usr/bin/env bash
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)

awk '
    function check_command() {
        if (command ~ /cargo (build|test|clippy|doc|llvm-cov|package|publish|install|deny)([[:space:]]|$)/) {
            # Rustc/rustdoc arguments after -- do not configure Cargo.
            sub(/ -- .*/, "", command)
            if (command !~ /(^|[[:space:]])--locked([[:space:]]|$)/) {
                printf "%s:%d: Cargo gate must enforce --locked: %s\n", FILENAME, start, command > "/dev/stderr"
                failed = 1
            }
            if (command ~ /cargo deny --locked check([[:space:]]|$)/) deny_gate = 1
            if (command ~ /cargo install --locked --version 0[.]19[.]0 cargo-deny([[:space:]]|$)/) deny_install = 1
        }
        command = ""
    }
    FNR == 1 { check_command() }
    /^[[:space:]]*#/ { next }
    {
        if (command == "") start = FNR
        line = $0
        continued = sub(/\\[[:space:]]*$/, "", line)
        command = command " " line
        if (!continued) check_command()
    }
    END {
        check_command()
        if (!deny_gate || !deny_install) {
            print "CI must install pinned cargo-deny and enforce its locked policy check" > "/dev/stderr"
            failed = 1
        }
        exit failed
    }
' "$root"/.github/workflows/*.yml

echo "PASS Cargo CI gates enforce locked dependency resolution"
