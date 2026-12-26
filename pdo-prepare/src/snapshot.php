<?php
/**
 * 给 PoC 用的机读接口：只返回数据库当前状态，不做任何渲染。
 * 判据固定为 id2_name，避免被页面上的提示文字误导。
 */
require __DIR__ . '/common.php';
header('Content-Type: application/json; charset=utf-8');

$rows  = snapshot();
$id2   = null;
foreach ($rows as $r) {
    if ((int)$r['id'] === 2) {
        $id2 = $r['name'];
    }
}
echo json_encode(['id2_name' => $id2, 'users' => $rows], JSON_UNESCAPED_UNICODE);
