<?php
// app/index.php — diem chay cua ung dung, dung de CHUNG MINH request co toi
// duoc application code hay khong (OOM xay ra truoc => file nay khong chay).
$marker = '/tmp/boot_marker.log';
@file_put_contents($marker, sprintf(
    "%s role=%s pid=%d sapi=%s php=%s memory_limit=%s\n",
    date('c'),
    getenv('LAB_ROLE') ?: 'unknown',
    getmypid(),
    PHP_SAPI,
    PHP_VERSION,
    ini_get('memory_limit')
), FILE_APPEND);

header('Content-Type: text/plain; charset=utf-8');
echo "app-ok\n";
echo "php=" . PHP_VERSION . "\n";
echo "sapi=" . PHP_SAPI . "\n";
echo "pid=" . getmypid() . "\n";
echo "memory_limit=" . ini_get('memory_limit') . "\n";
echo "post_max_size=" . ini_get('post_max_size') . "\n";
