#!/bin/bash
# Asks for an archive and extracts it with the moltzip program next to this file.
here="$(cd "$(dirname "$0")" && pwd)"
moltzip="$here/moltzip"

echo
echo "MoltZip (Mac test version)"
echo
echo "Drag an archive into this window, then press Return:"
# Without -r, so the backslashes Terminal puts before spaces are removed.
read archive
archive="${archive#\'}"
archive="${archive%\'}"
if [ ! -f "$archive" ]; then
    echo "There is no file at: $archive"
    exit 1
fi

echo
"$moltzip" check "$archive"
status=$?
if [ $status -ne 0 ] && [ $status -ne 3 ]; then
    exit $status
fi

echo
echo "  1  Extract and KEEP the archive (safe; needs the most space)"
echo "  2  Extract and REMOVE the archive while the files come out"
echo "  anything else: cancel"
printf "Your choice: "
read -r choice
echo
case "$choice" in
    1) "$moltzip" extract "$archive" --keep-archive ;;
    # moltzip itself asks once more before it removes anything.
    2) "$moltzip" extract "$archive" ;;
    *) echo "Cancelled. Nothing was changed." ;;
esac
