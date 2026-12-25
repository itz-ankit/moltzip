#!/bin/bash
# Runs one step of the GitHub workflow. When it fails, the lines that matter
# are also shown on the run's summary page, which needs no sign-in.
log="$RUNNER_TEMP/step.log"
bash -eo pipefail "$1" 2>&1 | tee "$log"
code=${PIPESTATUS[0]}
if [ "$code" -ne 0 ]; then
    note() { # GitHub wants line breaks and percent signs escaped.
        echo "::error title=$1::$(head -c 3500 | sed 's/%/%25/g' | awk '{printf "%s%%0A", $0}')"
    }
    grep -E -A6 '^error|panicked at|\.\.\. FAILED' "$log" | note "Errors"
    tail -n 30 "$log" | note "End of the log"
fi
exit "$code"
