#!/bin/bash

mydir=$(dirname "$0")
source "$mydir/common.sh"

TMP0=$(tmpfile dw-test_loadstore_multi-0)
TMP1=$(tmpfile dw-test_loadstore_multi-1)

size() { du -b "$1" | cut -f1; }

# STOREs only grow the file of the device they're sent to
node -s $TMP0 -s $TMP1 &
sleep 1

client -S size=[20000000],dev=0
client -S size=[40000000],dev=1

[ $(size $TMP0) -eq 20000000 ]
[ $(size $TMP1) -eq 40000000 ]

client -S size=[5000000],dev=0
[ $(size $TMP0) -eq 25000000 ]
[ $(size $TMP1) -eq 40000000 ]

client -S size=[3000000],dev=1
[ $(size $TMP0) -eq 25000000 ]
[ $(size $TMP1) -eq 43000000 ]

client -S size=[1000000],dev=0 -S size=[2000000],dev=1
[ $(size $TMP0) -eq 26000000 ]
[ $(size $TMP1) -eq 45000000 ]

kill_all SIGINT

# out-of-bounds accesses are bounded by the size of each device, as seen in the
# debug log of the node
log=$(tmpfile dw-test_loadstore_multi-log)

node -s ${TMP0},size=20000000 -s ${TMP1},size=18000000 &> $log &
sleep 1

# explicit offsets crossing the limit are truncated
client -S size=[4096],offset=[19999000],dev=0
client -S size=[4096],offset=[17999000],dev=1
grep -q "STORE: storing 1000 bytes from 19999000 offset" $log
grep -q "STORE: storing 1000 bytes from 17999000 offset" $log
[ $(size $TMP0) -eq 20000000 ]
[ $(size $TMP1) -eq 18000000 ]

client -L size=[4096],offset=[19999000]
client -L size=[4096],offset=[17999000],dev=1
grep -q "LOAD: loading 1000 bytes from 19999000 offset" $log
grep -q "LOAD: loading 1000 bytes from 17999000 offset" $log

# an offset beyond the limit of a device only is skipped on that device
client -S size=[1024],offset=[19000000],dev=1
client -L size=[1024],offset=[19000000],dev=1
[ $(grep -c "storage: offset 19000000 beyond storage size 18000000, skipping" $log) -eq 2 ]
client -S size=[1024],offset=[19000000],dev=0
grep -q "STORE: storing 1024 bytes from 19000000 offset" $log

# sequential accesses are rewound, and truncated if larger than the device
# (dw_client rejects dev=0 for LOADs, but it is the default)
client -S size=[19000000],dev=0 -S size=[19000000],dev=1
grep -q "STORE: storing 19000000 bytes from 0 offset" $log
grep -q "STORE: storing 18000000 bytes from 0 offset" $log

client -L size=[19000000] -L size=[19000000],dev=1
grep -q "LOAD: loading 19000000 bytes from 0 offset" $log
grep -q "LOAD: loading 18000000 bytes from 0 offset" $log
[ $(size $TMP0) -eq 20000000 ]
[ $(size $TMP1) -eq 18000000 ]

kill_all SIGINT

rm $log
rm $TMP0 $TMP1
