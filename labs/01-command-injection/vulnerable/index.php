<?php
// LAB 1 — Command Injection (VULNERABLE)
// Jalankan: php -S 0.0.0.0:8001 -t .
// Flag ada di ./flag.txt
$result = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['inputText'])) {
    $input = $_POST['inputText'];
    // BUG: input user masuk ke shell tanpa escape
    $result = shell_exec("echo " . $input . " | md5sum");
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Online MD5 Hash Generator</title>
  <style>
    body { font-family: Arial, sans-serif; display:flex; flex-direction:column;
           align-items:center; margin:0; background:#f4f4f4; }
    .header { margin-top:50px; text-align:center; }
    .container { background:#fff; padding:20px; border-radius:8px;
                 box-shadow:0 4px 8px rgba(0,0,0,.1); width:50%; max-width:600px;
                 text-align:center; margin-top:20px; }
    input[type=text] { width:300px; padding:10px; border:1px solid #ddd; border-radius:4px; }
    input[type=submit] { padding:10px 20px; background:#007bff; color:#fff;
                         border:none; border-radius:4px; cursor:pointer; }
    pre { text-align:left; background:#f8f8f8; padding:10px; overflow-x:auto; }
  </style>
</head>
<body>
<div class="header">
  <h1>Online MD5 Hash Generator</h1>
  <p>Quickly and securely generate MD5 hashes from your text</p>
</div>
<div class="container">
  <div class="description">
    <p>Enter the text you wish to convert into an MD5 hash.</p>
  </div>
  <form action="index.php" method="post">
    <input type="text" id="inputText" name="inputText" placeholder="Enter text here...">
    <input type="submit" value="Calculate MD5">
  </form>
</div>
<?php if ($result !== ''): ?>
<br />
<div class="container">
  <div class="description">
    <p>Here is the MD5 of your text:</p>
    <p><pre><?= htmlspecialchars($result) ?></pre></p>
  </div>
</div>
<?php endif; ?>
</body>
</html>
