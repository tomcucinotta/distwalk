#!/bin/bash
set -e

# Run the launcher on standalone fixtures so no network nodes, DPDK devices,
# or coverage files from the real suite are needed.
script_dir=$(cd "$(dirname "$0")" && pwd)
tmp_dir=$(mktemp -d)
trap 'rm -rf "$tmp_dir"' EXIT
mkdir "$tmp_dir/test" "$tmp_dir/src"
cd "$tmp_dir/test"
cp "$script_dir/run-tests.sh" .

printf '%s\n' '#!/bin/bash' 'sleep 20' > hang.sh
printf '%s\n' '#!/bin/bash' 'exit 0' > success.sh
printf '%s\n' '#!/bin/bash' 'exit 77' > skip.sh
printf '%s\n' '#!/bin/bash' 'exit 1' > fail.sh
chmod +x hang.sh success.sh skip.sh fail.sh

# Bound the regression test itself even when testing a broken launcher.
if ! DW_TEST_TIMEOUT=0.2s timeout 10s ./run-tests.sh hang.sh success.sh skip.sh fail.sh > output.txt 2>&1; then
    cat output.txt
    exit 1
fi

# Each fixture runs once per polling mode. A hanging test must not prevent
# the remaining tests from running or change their status classification.
[[ $(grep -c 'TEST hang.sh .*TIMEOUT' output.txt) -eq 3 ]]
[[ $(grep -c 'TEST success.sh .*SUCCESS' output.txt) -eq 3 ]]
[[ $(grep -c 'TEST skip.sh .*SKIPPED' output.txt) -eq 3 ]]
[[ $(grep -c 'TEST fail.sh .*ERROR' output.txt) -eq 3 ]]
