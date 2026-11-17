#!/bin/bash

mydir=$(dirname "$0")
source "$mydir/common.sh"

TMP=$(tmpfile dw-test_loadstore)
trace_log=$(tmpfile dw-test_loadstore-log)

node_bg -s ${TMP}
client -S 32000000
[ $(du -b $TMP | cut -f1) -eq 32000000 ]

client -L 1024
client -L unif:min=1024:max=2047
client --load-offset 0 -L 1024
client --load-offset unif:min=0:max=3071 -L 1024

client -L size=[1024],offset=[unif:min=0:max=3071]
client -L offset=[unif:min=0:max=3071],size=[1024]

client -L size=[unif:min=0:max=1023],offset=[unif:min=0:max=3071]
client -L offset=[unif:min=0:max=3071],size=[unif:min=0:max=1023]

client -L offset=[unif:min=0:max=3071],1024
client -L offset=[unif:min=0:max=3071],unif:min=0:max=3071

kill_all SIGKILL

strace_node_bg -s $TMP &> $trace_log
client --store-offset 17 -S 65536
grep -e " 17, SEEK_SET" $trace_log

client --store-offset 31 -S 65536
grep -e " 31, SEEK_SET" $trace_log

client --store-offset 0 -S sync,65536
client --store-offset 0 -S nosync,65536

client --store-offset unif:min=0:max=3071 -S 1024

client -S size=[1024],offset=[unif:min=0:max=3071]
client -S offset=[unif:min=0:max=3071],size=[1024]

client -S size=[unif:min=0:max=1023],offset=[unif:min=0:max=3071]
client -S offset=[unif:min=0:max=3071],size=[unif:min=0:max=1023]

client -S offset=[unif:min=0:max=3071],1024
client -S offset=[unif:min=0:max=3071],unif:min=0:max=3071

kill_all SIGINT

strace_node_bg -s $TMP --sync=100 > $trace_log 2>&1
sleep 1

kill_all SIGINT

[ $(grep -c fsync $trace_log) -ge 10 ]

# out-of-bounds accesses are truncated, skipped or rewound, as seen in the debug
# log of the node. The size is larger than the 16MiB preallocated in the file
SIZE=20000000

node_bg -s ${TMP},size=$SIZE &> $trace_log

# explicit offsets: crossing the limit, at it, beyond it and beyond 32 bits
client -S size=[4096],offset=[19999000]
grep -q "storage: truncating 4096 bytes at offset 19999000 " $trace_log
grep -q "STORE: storing 1000 bytes from 19999000 offset" $trace_log
[ $(stat -c %s $TMP) -eq $SIZE ]

client -L size=[4096],offset=[19999000]
grep -q "LOAD: loading 1000 bytes from 19999000 offset" $trace_log

for offset in 20000000 30000000 4294967296; do
    client -S size=[1024],offset=[$offset]
    client -L size=[1024],offset=[$offset]
    [ $(grep -c "storage: offset $offset beyond storage size $SIZE, skipping" $trace_log) -eq 2 ]
done
[ $(grep -c "STORE: storing" $trace_log) -eq 1 ]
[ $(grep -c "LOAD: loading" $trace_log) -eq 1 ]
[ $(stat -c %s $TMP) -eq $SIZE ]

# sequential accesses larger than the storage are rewound and truncated
client -S 32000000
grep -q "STORE: storing $SIZE bytes from 0 offset" $trace_log
[ $(stat -c %s $TMP) -eq $SIZE ]

client -L 32000000
grep -q "LOAD: loading $SIZE bytes from 0 offset" $trace_log

# sequential accesses not fitting in the remaining space are rewound
client -S 19000000
client -S 2000000
grep -q "STORE: storing 2000000 bytes from 0 offset" $trace_log

client -L 19000000
client -L 3000000
grep -q "LOAD: loading 3000000 bytes from 0 offset" $trace_log
[ $(stat -c %s $TMP) -eq $SIZE ]

kill_all SIGINT

# a LOAD going past the end of the file moves the file position, which must not
# affect where the following sequential STORE writes
node_bg -s ${TMP},size=$SIZE &> $trace_log
client -L 18000000
client -S 4096
grep -q "STORE: storing 4096 bytes from 18000000 offset" $trace_log
[ $(stat -c %s $TMP) -eq 18004096 ]
kill_all SIGINT

rm $trace_log

rm $TMP
