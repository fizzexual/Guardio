#!/usr/bin/env bash
# Build Guardio + GuardioTester for Paper 26.3 (Java 25) without Maven, against a local Paper 26.3 install.
# Git Bash, from this folder:  ./build-26.3.sh <paper-26.3 server folder that has run once (versions/ + libraries/)>
# Out: out/guardio-v<ver>-mc26.3.jar and out/GuardioTester-mc26.3.jar (readable builds, no ProGuard step).
# The Maven build (pom.xml, mvn package) stays the Paper/Purpur 1.21 build.
set -euo pipefail
PAPER="${1:?usage: ./build-26.3.sh <paper 26.3 server folder>}"
VER=$(sed -n "/<artifactId>pluginguard<\/artifactId>/{n;s#.*<version>\(.*\)</version>.*#\1#p}" pom.xml)
API=26.3
win() { cygpath -m "$1" 2>/dev/null || echo "$1"; }
CP="$(win "$PAPER/versions/paper-26.3.jar")"
while IFS= read -r j; do CP="$CP;$(win "$j")"; done < <(find "$PAPER/libraries" -name '*.jar')

rm -rf build out && mkdir -p build/c build/t out
javac --release 25 -encoding UTF-8 -proc:none -nowarn -cp "$CP" -d build/c src/main/java/com/fizz/pluginguard/*.java src/main/java/com/fizz/pluginguard/rt/*.java
for f in src/main/resources/*.yml; do
  sed -e "s#\${project.version}#$VER#g" -e "s#^api-version: .*#api-version: '$API'#" "$f" > "build/c/$(basename "$f")"
done
cat > build/manifest.txt <<EOF
Main-Class: com.fizz.pluginguard.GuardioLauncher
Premain-Class: com.fizz.pluginguard.GuardAgent
Agent-Class: com.fizz.pluginguard.GuardAgent
Can-Retransform-Classes: false
EOF
jar --create --file "out/guardio-v$VER-mc$API.jar" --manifest build/manifest.txt -C build/c .

javac --release 25 -encoding UTF-8 -proc:none -nowarn -cp "$CP" -d build/t test-harness/src/main/java/com/fizz/gtest/*.java
sed -e "s#\${project.version}#$VER#g" -e "s#^api-version: .*#api-version: '$API'#" \
  test-harness/src/main/resources/plugin.yml > build/t/plugin.yml
jar --create --file "out/GuardioTester-mc$API.jar" -C build/t .
ls -l out/
