<?php
// LAB 08 — Include Me (PATCHED)
// Fix: daftar halaman yang boleh di-include ditentukan di server (allowlist).
// Input user TIDAK pernah dipakai sebagai path file.
ini_set('display_errors', '0');
error_reporting(E_ALL);

$allowed = [
    'home.html'     => 'Home',
    'about.html'    => 'About',
    'services.html' => 'Services',
    'contact.html'  => 'Contact',
];

$page = $_GET['page'] ?? 'home.html';
$valid = is_string($page) && isset($allowed[$page]);
if (!$valid) {
    http_response_code(404);
    $active = '';
    $title = 'Not found';
} else {
    $active = $page;
    $title = $allowed[$page];
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title><?= htmlspecialchars($title) ?> — Lumen Notes</title>
  <link rel="stylesheet" href="style.css">
</head>
<body>
  <header class="site-header">
    <a class="brand" href="index.php?page=home.html">
      <span class="brand-mark">L</span> Lumen Notes
    </a>
    <nav>
      <a href="index.php?page=home.html" class="<?= $active === 'home.html' ? 'active' : '' ?>">Home</a>
      <a href="index.php?page=about.html" class="<?= $active === 'about.html' ? 'active' : '' ?>">About</a>
      <a href="index.php?page=services.html" class="<?= $active === 'services.html' ? 'active' : '' ?>">Services</a>
      <a href="index.php?page=contact.html" class="<?= $active === 'contact.html' ? 'active' : '' ?>">Contact</a>
    </nav>
  </header>

  <main class="page">
    <?php if (!$valid): ?>
      <section class="hero">
        <p class="eyebrow">404</p>
        <h1>Page not found.</h1>
        <p class="lead">The page you requested is not available.</p>
        <a class="btn" href="index.php?page=home.html">Back to home</a>
      </section>
    <?php else: ?>
      <?php include __DIR__ . '/' . $page; ?>
    <?php endif; ?>
  </main>

  <footer class="site-footer">
    <p>&copy; 2026 Lumen Notes — small studio, clear writing.</p>
    <p class="fine">Versi lab: <strong>patched</strong> (port 8018)</p>
  </footer>
</body>
</html>
