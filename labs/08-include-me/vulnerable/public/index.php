<?php
// LAB 08 — Include Me (VULNERABLE)
// Bug: parameter GET `page` langsung dipakai di include() tanpa validasi.
//
// Catatan lab lokal:
// Di target HackerDNA asli, path absolut seperti /flag.txt dan /etc/passwd
// mengarah ke root filesystem target. Supaya lab ini mandiri (tanpa sudo dan
// tanpa menulis ke /), path absolut dipetakan ke folder rootfs/ di sebelah
// folder public/. Path relatif tetap diperlakukan apa adanya oleh include().
ini_set('display_errors', '1');
error_reporting(E_ALL);

$page = $_GET['page'] ?? 'home.html';
if (!is_string($page) || $page === '') {
    $page = 'home.html';
}

if ($page[0] === '/') {
    $target = dirname(__DIR__) . '/rootfs' . $page;
} else {
    $target = __DIR__ . '/' . $page;
}

$titles = [
    'home.html'     => 'Home',
    'about.html'    => 'About',
    'services.html' => 'Services',
    'contact.html'  => 'Contact',
];
$active = basename($page);
$title = $titles[$active] ?? 'Page';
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
    <?php include($target); ?>
  </main>

  <footer class="site-footer">
    <p>&copy; 2026 Lumen Notes — small studio, clear writing.</p>
    <p class="fine">Versi lab: <strong>vulnerable</strong> (port 8008)</p>
  </footer>
</body>
</html>
