<?php
/**
 * 本地靶场管理端点：把判据位 id=2 的 name 恢复成 bob。
 * 只绑在 127.0.0.1，不对外暴露；真实系统里绝不能有这种接口。
 */
require __DIR__ . '/common.php';
header('Content-Type: application/json; charset=utf-8');

reset_target();
echo json_encode(['ok' => true, 'id2_name' => 'bob'], JSON_UNESCAPED_UNICODE);
