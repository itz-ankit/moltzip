#!/bin/bash
# Checks MoltZip on this Mac with small archives it makes itself, in a
# temporary folder that is removed at the end. Touches none of your files.
here="$(cd "$(dirname "$0")" && pwd)"
moltzip="$here/moltzip"
work="$(mktemp -d "${TMPDIR:-/tmp}/moltzip-test.XXXXXX")" || exit 1
trap 'rm -rf "$work"' EXIT
export MOLTZIP_STATE_DIR="$work/state" COPYFILE_DISABLE=1
cd "$work" || exit 1
failed=0
bad() { echo "FAILED  $1"; failed=1; }

echo "MoltZip self test on macOS $(sw_vers -productVersion 2>/dev/null) $(uname -m)"
"$moltzip" --version || { echo "FAILED  the program does not start"; exit 1; }

mkdir -p src/folder/deep src/empty
i=0
while [ $i -lt 200 ]; do
    echo "file $i $RANDOM" > "src/folder/$i.txt"
    i=$((i + 1))
done
dd if=/dev/urandom of=src/random.bin bs=1048576 count=60 2>/dev/null
dd if=/dev/zero of=src/zeros.bin bs=1048576 count=20 2>/dev/null
echo "caf" > "src/folder/deep/name with spaces.txt"
(cd src && zip -qr ../a.zip .)
tar -cf a.tar -C src .
tar -czf a.tar.gz -C src .
tar -cjf a.tar.bz2 -C src .
tar -cJf a.tar.xz -C src .

for a in a.zip a.tar a.tar.gz a.tar.bz2 a.tar.xz; do
    [ -s "$a" ] || { echo "skipped $a (could not be made here)"; continue; }

    cp "$a" "keep-$a"
    if "$moltzip" extract "keep-$a" -o out-keep --keep-archive --keep-free 0 >log 2>&1 &&
        diff -r src out-keep >>log 2>&1 && cmp "$a" "keep-$a"; then
        echo "ok      $a, archive kept"
    else
        bad "$a, archive kept"; tail -n 3 log
    fi

    cp "$a" "in-$a"
    if "$moltzip" extract "in-$a" -o out-in --yes --keep-free 0 >log 2>&1 &&
        diff -r src out-in >>log 2>&1 && [ ! -e "in-$a" ]; then
        echo "ok      $a, in place"
    else
        bad "$a, in place"; tail -n 3 log
    fi

    # Killed again and again on the way, then finished.
    cp "$a" "kill-$a"
    for delay in 0.05 0.1 0.2 0.3; do
        [ -e "kill-$a" ] || break
        "$moltzip" extract "kill-$a" -o out-kill --yes --keep-free 0 >log 2>&1 &
        pid=$!
        sleep $delay
        kill -9 $pid 2>/dev/null
        wait $pid 2>/dev/null
    done
    if { [ ! -e "kill-$a" ] || "$moltzip" extract "kill-$a" -o out-kill --yes --keep-free 0 >log 2>&1; } &&
        diff -r src out-kill >>log 2>&1; then
        echo "ok      $a, killed and continued"
    else
        bad "$a, killed and continued"; tail -n 3 log
    fi
    rm -rf out-keep out-in out-kill "keep-$a" "in-$a" "kill-$a" "in-$a".moltzip* "kill-$a".moltzip*
done

echo
if [ $failed -eq 0 ]; then
    echo "ALL PASSED. Please send this text back."
else
    echo "SOMETHING FAILED. Do not use MoltZip on real archives. Please send this text back."
fi
exit $failed
