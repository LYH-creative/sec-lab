<?php
// 模拟一个"文件上传漏洞"入口：不做任何校验，直接落到 uploads/
// 仅用于本地靶场练习，冰蝎 shell 上传后由客户端连接
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_FILES['file'])) {
    $dst = __DIR__ . '/uploads/' . basename($_FILES['file']['name']);
    if (move_uploaded_file($_FILES['file']['tmp_name'], $dst)) {
        echo "OK: /uploads/" . basename($_FILES['file']['name']) . "\n";
    } else {
        echo "FAIL\n";
    }
    exit;
}
?>
<!doctype html><meta charset="utf-8">
<title>behinder lab upload</title>
<h3>Local upload lab (no filter)</h3>
<form method="post" enctype="multipart/form-data">
  <input type="file" name="file"><button>upload</button>
</form>
