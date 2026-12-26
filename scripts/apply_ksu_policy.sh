#!/system/bin/sh
/data/local/tmp/ksud sepolicy patch 'type ksu domain'
echo TYPE_RC=$?
/data/local/tmp/ksud sepolicy patch 'permissive ksu'
echo PERM_RC=$?
echo id
id
