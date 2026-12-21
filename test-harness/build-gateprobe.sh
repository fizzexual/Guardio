#!/usr/bin/env bash
# Builds out/GateProbe.jar, the probe plugin for the runtime gate live check.
# Git Bash, from the repo root:  ./test-harness/build-gateprobe.sh <paper-26.3 server folder that has run once>
set -euo pipefail
PAPER="${1:?usage: ./test-harness/build-gateprobe.sh <paper 26.3 server folder>}"
win() { cygpath -m "$1" 2>/dev/null || echo "$1"; }
CP="$(win "$PAPER/versions/paper-26.3.jar")"
while IFS= read -r j; do CP="$CP;$(win "$j")"; done < <(find "$PAPER/libraries" -name '*.jar')
rm -rf build/gp && mkdir -p build/gp out
javac --release 25 -encoding UTF-8 -proc:none -nowarn -cp "$CP" -d build/gp test-harness/gateprobe/com/fizz/gprobe/*.java
cp test-harness/gateprobe/plugin.yml build/gp/plugin.yml
jar --create --file out/GateProbe.jar -C build/gp .
ls -l out/GateProbe.jar
