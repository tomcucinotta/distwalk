#!/bin/bash

mydir=$(dirname "$0")
source "$mydir/common.sh"

TMP=$(tmpfile dw-test_loadstore_odirect)

node_bg -s $TMP --odirect
client -S 33554432
[ $(du -b $TMP | cut -f1) -eq 33554432 ]

client -L 33554432

kill_all SIGINT

# out-of-bounds accesses: the storage size is not a multiple of the block size,
# so the limit is rounded down to it
log=$(tmpfile dw-test_loadstore_odirect-log)
SIZE=20000000

node_bg -s ${TMP},size=$SIZE --odirect &> $log
BLK=$(stat -c %o $TMP)
LIMIT=$((SIZE / BLK * BLK))
LAST=$((LIMIT - BLK))

# sequential STOREs advance through the storage
client -S $BLK
client -S $BLK
grep -q "STORE: storing $BLK bytes from $BLK offset" $log

# explicit offsets crossing the limit, and beyond it
client -S size=[$((2 * BLK))],offset=[$LAST]
client -L size=[$((2 * BLK))],offset=[$LAST]
grep -q "STORE: storing $BLK bytes from $LAST offset" $log
grep -q "LOAD: loading $BLK bytes from $LAST offset" $log

for offset in $LIMIT 30000000; do
    client -S size=[$BLK],offset=[$offset]
    client -L size=[$BLK],offset=[$offset]
done
[ $(grep -c "beyond storage size $LIMIT, skipping" $log) -eq 4 ]

# sequential accesses larger than the storage are rewound and truncated
client -S 33554432
grep -q "STORE: storing $LIMIT bytes from 0 offset" $log
[ $(stat -c %s $TMP) -le $SIZE ]
client -L 33554432
grep -q "LOAD: loading $LIMIT bytes from 0 offset" $log

# unaligned sizes and offsets are rounded up to the block size
client -L size=[1000],offset=[1000]
grep -q "LOAD: loading $BLK bytes from $BLK offset" $log

kill_all SIGINT

rm $log
rm $TMP
