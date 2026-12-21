#!/usr/bin/env bash
# Offline tests (no server): build first with ./build-26.3.sh <paper folder>, then
#   ./run-tests.sh <paper 26.3 server folder> [extra known-clean jars or folders...]
# Compiles every src/test/java/**/*Test.java and runs each one's main(<workdir>, <clean jars...>).
# Paper's libraries/ folder is always passed as known-clean (false-alarm check). Exit code = number of failing tests.
set -uo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash must not rewrite the ;-separated classpath (it dropped the Paper libraries)
PAPER="${1:?usage: ./run-tests.sh <paper 26.3 server folder> [clean jars...]}"
shift
win() { cygpath -m "$1" 2>/dev/null || echo "$1"; }
CP="$(win "$PAPER/versions/paper-26.3.jar")"
while IFS= read -r j; do CP="$CP;$(win "$j")"; done < <(find "$PAPER/libraries" -name '*.jar')
rm -rf build/test build/testwork && mkdir -p build/test build/testwork
mapfile -t SRC < <(find src/test/java -name '*.java')
javac --release 25 -encoding UTF-8 -proc:none -nowarn -cp "build/c;$CP" -d build/test "${SRC[@]}" || exit 100
failed=0
for t in $(cd build/test && find . -name '*Test.class' | sed 's#^\./##; s#\.class$##; s#/#.#g' | sort); do
  echo "== $t"
  mkdir -p "build/testwork/$t"
  java -cp "build/test;build/c;$CP" "$t" "build/testwork/$t" "$(win "$PAPER/libraries")" "$@"
  rc=$?
  [ $rc -ne 0 ] && { echo "!! $t exit $rc"; failed=$((failed+1)); }
done
echo "TESTS DONE: $failed failing test class(es)"
exit $failed
