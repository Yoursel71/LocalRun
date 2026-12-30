#!/bin/sh
# Builds the clean Windows image for the LocalRun sandbox. Needs no root, installs no
# packages, and changes no service, group, or firewall rule.
#
#   sandbox/build-image.sh /path/to/Windows11.iso [--replace]
#
# DOTNET may name a .NET 8 SDK that is not on PATH. PROGRAM may name a folder with an
# already published LocalRun.Agent.exe and LocalRun.Runner.exe.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
[ $# -ge 1 ] || { sed -n '2,8s/^# \{0,1\}//p' "$0"; exit 2; }
iso=$1
shift
program=${PROGRAM:-}
if [ -z "$program" ]; then
    program=$(mktemp -d)
    trap 'rm -rf "$program"' EXIT
    for project in LocalRun.Agent LocalRun.Runner; do
        "${DOTNET:-dotnet}" publish "$root/agent/$project" -c Release -r win-x64 --self-contained true \
            -p:EnableWindowsTargeting=true -o "$program" --nologo -v quiet
    done
fi
python=$root/backend/.venv/bin/python
[ -x "$python" ] || python=python3
cd "$root/backend"
"$python" -m localrun.sandbox.image --iso "$iso" --program "$program" "$@"
