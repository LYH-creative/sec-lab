<?php
/**
 * 探测二：GBK 宽字节 + 模拟预处理，mysqlnd 是否还会留下转义缺口。
 * 0xbf 后跟 \ 在 GBK 下组成一个汉字，若 PDO 只把 ' 转成 \' 而不处理 \，
 * 就能逃逸出字符串；若它连 \ 一起转义，则这条路也被堵死。
 */
$dsn = 'mysql:host=127.0.0.1;dbname=pdolab;charset=gbk';
$in  = "1\xbf'; UPDATE users SET name='pwned' WHERE id=1-- ";

foreach ([true, false] as $emulate) {
    $pdo = new PDO($dsn, 'root', 'root123', [
        PDO::ATTR_ERRMODE               => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_EMULATE_PREPARES      => $emulate,
        PDO::MYSQL_ATTR_MULTI_STATEMENTS => true,
    ]);
    echo $emulate ? "--- emulate=true ---\n" : "--- emulate=false ---\n";
    echo 'charset : ' . $pdo->query("SELECT @@session.character_set_client")->fetchColumn() . "\n";
    echo 'inputhex: ' . bin2hex($in) . "\n";
    echo 'quotehex: ' . bin2hex($pdo->quote($in)) . "\n";
}
