#!/usr/bin/env bash
# Offline tests (no server): build first with ./build.sh <paper folder>, then
#   ./run-tests.sh [--java <java executable>] <paper server folder> [extra known-clean jars or folders...]
# Compiles every src/test/java/**/*Test.java for Java 17 and runs each one's main(<workdir>, <clean jars...>) against
# build/c (what the jar holds, relocated ASM included), on the java of the PATH or the one given. Paper's libraries/ folder is always passed as known-clean
# (false-alarm check). Exit code = number of failing test classes.
set -uo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash must not rewrite the ;-separated classpath (it dropped the Paper libraries)
JAVA=java
if [ "${1:-}" = "--java" ]; then JAVA="${2:?--java needs a path}"; shift 2; fi
PAPER="${1:?usage: ./run-tests.sh [--java <java executable>] <paper server folder> [clean jars...]}"
shift
win() { cygpath -m "$1" 2>/dev/null || echo "$1"; }
CLEAN=()
for j in "$@"; do
  [ -e "$j" ] || { echo "no such clean jar or folder: $j" >&2; exit 100; }
  CLEAN+=("$(win "$j")") # Java on Windows cannot open a /d/... path and would check nothing
done
SEP=';'; case "$(uname -s)" in Linux*|Darwin*) SEP=':';; esac
VER=$(sed -n "/<artifactId>pluginguard<\/artifactId>/{n;s#.*<version>\(.*\)</version>.*#\1#p}" pom.xml | tr -d '\r')
# the classes as a folder, not the jar: run from a jar, Guardio's self-integrity check would judge the test runs
JAR="build/c"
[ -f "out/guardio-v$VER.jar" ] || { echo "no out/guardio-v$VER.jar: run ./build.sh first" >&2; exit 100; }
FEATURE=$("$JAVA" -XshowSettings:properties -version 2>&1 | sed -n 's/.*java\.specification\.version = //p' | tr -d '\r')
[ -n "$FEATURE" ] || { echo "cannot run $JAVA" >&2; exit 100; }
# a plain runtime has no compiler for the tests' fixtures: this one compiles them then
JAVAC="$(win "$(command -v javac)")"
[ -f "$JAVAC" ] || JAVAC="$JAVAC.exe"
CP=""
while IFS= read -r j; do CP="$CP$SEP$(win "$j")"; done < <(find "$PAPER/versions" "$PAPER/libraries" -name '*.jar')
CLASSES="build/test-java$FEATURE"
WORK="build/testwork-java$FEATURE"
rm -rf "$CLASSES" "$WORK" && mkdir -p "$CLASSES" "$WORK"
mapfile -t SRC < <(find src/test/java -name '*.java')
javac --release 17 -encoding UTF-8 -proc:none -nowarn -cp "$JAR$CP" -d "$CLASSES" "${SRC[@]}" || exit 100
failed=0
echo "Tests on Java $FEATURE against $JAR, server API from $PAPER"
for t in $(cd "$CLASSES" && find . -name '*Test.class' | sed 's#^\./##; s#\.class$##; s#/#.#g' | sort); do
  echo "== $t"
  mkdir -p "$WORK/$t"
  "$JAVA" -Dguardio.test.javac="$JAVAC" -cp "$CLASSES$SEP$JAR$CP" "$t" "$WORK/$t" "$(win "$PAPER/libraries")" ${CLEAN[@]+"${CLEAN[@]}"}
  rc=$?
  [ $rc -ne 0 ] && { echo "!! $t exit $rc"; failed=$((failed+1)); }
done
echo "TESTS DONE: $failed failing test class(es) on Java $FEATURE"
exit $failed
