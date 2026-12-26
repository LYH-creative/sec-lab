<?php
require __DIR__ . '/common.php';

/**
 * L3 · 白名单修复（保持 emulate=true，只加校验）
 *
 * 这一格对照 L1，变量变成"是否校验标识符"：
 *   L1：用户输入直接进 ORDER BY
 *   L3：用户输入先查白名单映射，只有 id/name/role 三个合法值能出去
 *
 * 注意 PDO 本身没有任何"绑定标识符"的 API —— 表名、列名、ORDER BY、
 * LIMIT 这些位置只能靠白名单/严格映射。这是 PDO 失效的第三种常见形态。
 */
$allowed = [
    'id'   => 'id',
    'name' => 'name',
    'role' => 'role',
];
$key   = $_GET['order'] ?? 'id';
$order = $allowed[$key] ?? 'id';
$sql   = 'SELECT id,name,role FROM users ORDER BY ' . $order;

$err      = '';
$resulted = [];
try {
    $pdo  = connect_db(true);            // 开关和 L1 一样，故意不改
    $stmt = $pdo->prepare($sql);
    $stmt->execute();
    $resulted = $stmt->fetchAll(PDO::FETCH_ASSOC);
    $stmt->closeCursor();
} catch (Throwable $e) {
    $err = $e->getMessage();
}

$sqlHtml   = h($sql);
$keyHtml   = h($key);
$errHtml   = $err === '' ? '<span class="tag ok">无异常</span>' : '<pre class="err">' . h($err) . '</pre>';
$rowsHtml  = '';
foreach ($resulted as $r) {
    $rowsHtml .= '<tr><td>' . h($r['id']) . '</td><td>' . h($r['name'])
              . '</td><td>' . h($r['role']) . '</td></tr>';
}

$body = <<<HTML
<h1>L3 · 白名单修复 <span class="tag ok">emulate=true</span></h1>
<p class="sub">开关和 L1 完全相同，只加了白名单映射。prepare 管不到的标识符，必须自己校验。</p>

<form method="get" action="l3.php">
  <label>order 参数</label>
  <div class="row">
    <input name="order" value="{$keyHtml}" autocomplete="off">
    <button type="submit">发送</button>
  </div>
</form>
<p class="hint">同一 payload 打进来，白名单外的值会被换成默认的 <code>id</code>。</p>

<h2>白名单过滤后真正执行的 SQL</h2>
<pre class="sql">{$sqlHtml}</pre>

<h2>异常</h2>
{$errHtml}

<h2>这条 SELECT 的返回行</h2>
<table><thead><tr><th>id</th><th>name</th><th>role</th></tr></thead><tbody>{$rowsHtml}</tbody></table>
HTML;

page('l3', 'L3 · 白名单修复', $body);
