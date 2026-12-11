<?php
// LAB 1 — Command Injection (PATCHED)
// Fix: tidak pakai shell sama sekali. hash() murni PHP.
$result = '';
$input  = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['inputText'])) {
    $input = (string) $_POST['inputText'];
    // FIX 1 (terbaik): tidak menyentuh shell. Tidak ada yang bisa diinject.
    $result = hash('md5', $input) . "  -";
}
?>
<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>MD5 Generator (Patched)</title></head>
<body style="font-family:Arial;text-align:center;margin-top:50px">
  <h1>Online MD5 Hash Generator</h1>
  <form action="index.php" method="post">
    <input type="text" name="inputText" placeholder="Enter text here..." size="40">
    <input type="submit" value="Calculate MD5">
  </form>
  <?php if ($result !== ''): ?>
    <div style="margin-top:20px">
      <p>Here is the MD5 of your text:</p>
      <pre style="display:inline-block;background:#f8f8f8;padding:10px"><?= htmlspecialchars($result) ?></pre>
    </div>
  <?php endif; ?>
  <p style="color:#666;font-size:12px;margin-top:40px">
    Patched: <code>hash('md5', $input)</code> — tanpa shell.
  </p>
</body>
</html>
