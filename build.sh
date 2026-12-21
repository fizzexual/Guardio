#!/usr/bin/env bash
# Builds the one Guardio jar for Minecraft 1.19 to 26.3 (Java 17 and newer), and the test plugins, without Maven.
# Git Bash, from this folder, with a JDK 17 or newer on the PATH:
#
#   ./build.sh <paper server folder that has run once> [maven repository, default ~/.m2/repository]
#
# Give it a Paper 1.19 server: then nothing newer than the oldest supported API can slip in.
# Needs ASM $ASM (asm, asm-tree, asm-commons) in the Maven repository.
# Out: out/guardio-v<ver>.jar, out/GuardioTester.jar, out/GateProbe.jar (readable builds, no ProGuard step).
set -euo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash must not rewrite the ;-separated classpaths
PAPER="${1:?usage: ./build.sh <paper server folder> [maven repository]}"
REPO="${2:-$HOME/.m2/repository}"
ASM=9.9.1
win() { cygpath -m "$1" 2>/dev/null || echo "$1"; }
SEP=';'; case "$(uname -s)" in Linux*|Darwin*) SEP=':';; esac

asm_jar() {
    local f="$REPO/org/ow2/asm/$1/$ASM/$1-$ASM.jar"
    [ -f "$f" ] || { echo "missing $f (ASM $ASM is needed)" >&2; exit 1; }
    win "$f"
}
ASM_CORE=$(asm_jar asm)
ASM_TREE=$(asm_jar asm-tree)
ASM_COMMONS=$(asm_jar asm-commons)

VER=$(sed -n "/<artifactId>pluginguard<\/artifactId>/{n;s#.*<version>\(.*\)</version>.*#\1#p}" pom.xml | tr -d '\r')

# ASM comes first: the server's own, older ASM is on its classpath too
CP="$ASM_CORE$SEP$ASM_TREE"
while IFS= read -r j; do CP="$CP$SEP$(win "$j")"; done < <(find "$PAPER/versions" "$PAPER/libraries" -name '*.jar')
javac_17() { javac --release 17 -encoding UTF-8 -proc:none -nowarn -cp "$CP" "$@"; }

rm -rf build out && mkdir -p build/raw build/c build/t build/gp out
javac_17 -d build/raw src/main/java/com/fizz/pluginguard/*.java src/main/java/com/fizz/pluginguard/rt/*.java
java -cp "$ASM_CORE$SEP$ASM_TREE$SEP$ASM_COMMONS" tools/Relocate.java build/c build/raw "$ASM_CORE" "$ASM_TREE"

cp -r src/main/resources/. build/c/
for f in build/c/*.yml; do sed -i "s#\${project.version}#$VER#g" "$f"; done
# Paper 1.20.5+ rewrites a plugin jar into plugins/.paper-remapped unless it says it needs no remapping. Guardio uses
# no server internals, and its own copy must stay byte for byte: that is how the gate knows it is Guardio.
cat > build/manifest.txt <<EOF
Main-Class: com.fizz.pluginguard.GuardioLauncher
Premain-Class: com.fizz.pluginguard.GuardAgent
Agent-Class: com.fizz.pluginguard.GuardAgent
Can-Retransform-Classes: false
paperweight-mappings-namespace: mojang
EOF
JAR="out/guardio-v$VER.jar"
jar --create --file "$JAR" --manifest build/manifest.txt -C build/c .

# nothing may still point at the unmoved ASM, and every class must load on Java 17
if grep -rqa "org/objectweb/asm" build/c/com; then echo "ASM was not fully relocated" >&2; exit 1; fi
NEW=$(find build/c -name '*.class' -exec sh -c 'for f; do v=$(od -An -j6 -N2 -tu1 "$f" | awk "{print \$1*256+\$2}"); [ "$v" -le 61 ] || echo "$f"; done' sh {} +)
if [ -n "$NEW" ]; then echo "classes newer than Java 17: $NEW" >&2; exit 1; fi

javac_17 -d build/t test-harness/src/main/java/com/fizz/gtest/*.java
sed "s#\${project.version}#$VER#g" test-harness/src/main/resources/plugin.yml > build/t/plugin.yml
jar --create --file out/GuardioTester.jar -C build/t .

javac_17 -d build/gp test-harness/gateprobe/com/fizz/gprobe/*.java
cp test-harness/gateprobe/plugin.yml build/gp/plugin.yml
jar --create --file out/GateProbe.jar -C build/gp .
ls -l out/
