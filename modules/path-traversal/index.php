<?php
declare(strict_types=1);

require_once __DIR__ . '/../../config/lab.php';
require_once __DIR__ . '/../../includes/layout.php';

$mode = ($_GET['mode'] ?? 'vulnerable') === 'secure' ? 'secure' : 'vulnerable';
$vulnerable = ($mode === 'vulnerable');

$labRoot = realpath(__DIR__ . '/files');
$publicDir = realpath(__DIR__ . '/files/public');

$allowedFiles = [
    'welcome.txt' => 'Welcome (public)',
    'security-policy.txt' => 'Security policy (public)',
    'user-manual.txt' => 'User manual (public)',
];

$requestedFile = (string) ($_GET['file'] ?? 'welcome.txt');
$fileContent = null;
$errorMessage = '';
$traversalDetected = false;
$sandboxBlocked = false;
$resolvedRelative = '(unresolved)';

if ($labRoot === false || $publicDir === false) {
    $errorMessage = 'Lab files directory could not be found.';
} elseif ($requestedFile !== '') {
    if ($vulnerable) {
        $candidatePath = $publicDir . DIRECTORY_SEPARATOR . $requestedFile;
        $realTarget = realpath($candidatePath);

        if ($realTarget === false || !is_file($realTarget)) {
            $errorMessage = 'File not found at the requested path.';
        } else {
            $normRoot = rtrim(str_replace('\\', '/', $labRoot), '/') . '/';
            $normPublic = rtrim(str_replace('\\', '/', $publicDir), '/') . '/';
            $normTarget = str_replace('\\', '/', $realTarget);

            if (!str_starts_with($normTarget, $normRoot)) {
                $sandboxBlocked = true;
                $errorMessage = 'Lab safety boundary triggered: the path escaped the lab folder. Try ../private/mock-config.ini.';
            } else {
                $resolvedRelative = 'files/' . substr($normTarget, strlen($normRoot));
                $fileContent = (string) file_get_contents($realTarget);
                if (!str_starts_with($normTarget, $normPublic)) {
                    $traversalDetected = true;
                }
            }
        }
    } else {
        $cleanName = basename($requestedFile);

        if ($cleanName !== $requestedFile || !array_key_exists($cleanName, $allowedFiles)) {
            http_response_code(403);
            $errorMessage = '403 Forbidden: filename rejected. Only explicitly allowlisted files inside files/public/ are permitted.';
        } else {
            $realTarget = realpath($publicDir . DIRECTORY_SEPARATOR . $cleanName);
            $normPublic = rtrim(str_replace('\\', '/', $publicDir), '/') . '/';
            $normTarget = $realTarget !== false ? str_replace('\\', '/', $realTarget) : '';

            if ($realTarget === false || !is_file($realTarget) || !str_starts_with($normTarget, $normPublic)) {
                http_response_code(403);
                $errorMessage = '403 Forbidden: resolved path does not stay within the authorized public directory.';
            } else {
                $resolvedRelative = 'files/public/' . $cleanName;
                $fileContent = (string) file_get_contents($realTarget);
            }
        }
    }
}

vl_header('Path Traversal', 'Module 07: Path Traversal');
?>
  <header class="page-head">
    <div class="page-head-copy">
      <h1>Path validation and directory confinement</h1>
      <p class="lead">
        Inspect how relative sequences (<code>../</code> or <code>..\</code>) escape <code>files/public/</code> into <code>files/private/</code> when canonical paths are not verified.
      </p>
    </div>
    <span class="page-head-meta">07 / 08</span>
  </header>

  <div class="mode-bar">
    <div class="tabs">
      <a class="tab <?= $vulnerable ? 'active-vuln' : '' ?>" href="?mode=vulnerable&file=<?= urlencode($requestedFile) ?>">
        Vulnerable
      </a>
      <a class="tab <?= !$vulnerable ? 'active-secure' : '' ?>" href="?mode=secure&file=<?= urlencode($requestedFile) ?>">
        Fixed
      </a>
    </div>
    <span class="badge <?= $vulnerable ? 'badge-vuln' : 'badge-secure' ?>">
      <?= $vulnerable ? 'Direct path concatenation' : 'Allowlist, basename() and realpath()' ?>
    </span>
  </div>

  <section class="panel">
    <h2>Public document viewer</h2>

    <form method="get">
      <input type="hidden" name="mode" value="<?= h($mode) ?>">
      <label for="file"><code>file</code> parameter</label>
      <div class="inline-field">
        <input id="file" name="file" value="<?= h($requestedFile) ?>" placeholder="welcome.txt" required>
        <button class="button" type="submit">Read file</button>
      </div>
    </form>

    <p class="hint">Authorized public files (<code>files/public/</code>):</p>
    <div class="payload-list">
      <?php foreach ($allowedFiles as $fname => $label): ?>
        <a class="payload-chip" href="?mode=<?= h($mode) ?>&file=<?= urlencode($fname) ?>">
          <?= h($fname) ?>
        </a>
      <?php endforeach; ?>
    </div>

    <details class="hint-box">
      <summary>Path Traversal test cases (fictional files in files/private/)</summary>
      <div class="payload-list">
        <a class="payload-chip" href="?mode=<?= h($mode) ?>&file=<?= urlencode('../private/mock-config.ini') ?>">
          ../private/mock-config.ini
        </a>
        <a class="payload-chip" href="?mode=<?= h($mode) ?>&file=<?= urlencode('../private/dummy-keys.txt') ?>">
          ../private/dummy-keys.txt
        </a>
        <a class="payload-chip" href="?mode=<?= h($mode) ?>&file=<?= urlencode('..\\private\\mock-config.ini') ?>">
          ..\private\mock-config.ini
        </a>
      </div>
    </details>

    <div class="result neutral">
      <strong>Path resolution inspector</strong>
      <p>Requested parameter: <code><?= h($requestedFile) ?></code></p>
      <p>Expected base directory: <code>files/public/</code></p>
      <p>Resolved path: <code><?= h($resolvedRelative) ?></code></p>
    </div>

    <?php if ($traversalDetected): ?>
      <div class="result exploit">
        <strong>Path Traversal confirmed</strong>
        <p>
          The relative sequence escaped <code>files/public/</code> and read a fictional restricted file from <code>files/private/</code>. Switch to Fixed mode to verify it is blocked.
        </p>
      </div>
    <?php endif; ?>

    <?php if ($errorMessage !== ''): ?>
      <div class="result <?= $sandboxBlocked ? 'warning' : 'error' ?>">
        <strong><?= h($errorMessage) ?></strong>
      </div>
    <?php elseif ($fileContent !== null): ?>
      <div class="result <?= $traversalDetected ? 'error' : 'success' ?>">
        <strong>File contents</strong>
        <pre><?= h($fileContent) ?></pre>
      </div>
    <?php endif; ?>
  </section>

  <?php
  vl_code_compare(
      "// Vulnerable: concatenates GET parameter directly\n"
      . "\$path = __DIR__ . '/files/public/' . \$_GET['file'];\n"
      . "echo file_get_contents(\$path);",
      "// Fixed: allowlist + basename() + realpath() prefix verification\n"
      . "\$allowed = ['welcome.txt', 'security-policy.txt', 'user-manual.txt'];\n"
      . "\$name = basename(\$_GET['file'] ?? '');\n"
      . "if (!in_array(\$name, \$allowed, true)) {\n"
      . "    http_response_code(403); exit;\n"
      . "}\n"
      . "\$base = realpath(__DIR__ . '/files/public') . DIRECTORY_SEPARATOR;\n"
      . "\$target = realpath(\$base . \$name);\n"
      . "if (\$target === false || !str_starts_with(\$target, \$base)) {\n"
      . "    http_response_code(403); exit;\n"
      . "}"
  );
  ?>

  <section class="explain">
    <h2>Why stripping <code>../</code> is not enough</h2>
    <ul>
      <li>Naive string replacement like <code>str_replace('../', '', $file)</code> breaks against nested sequences, Windows backslashes (<code>\</code>), or double URL encoding.</li>
      <li>Reliable defense combines an explicit allowlist with <code>realpath()</code> to confirm the canonical path stays strictly inside the base directory.</li>
    </ul>
  </section>

  <aside class="notice">
    <strong>Lab isolation:</strong> even in vulnerable mode, this viewer confines reads to <code>modules/path-traversal/files/</code> so exercises only access fictional lab files.
  </aside>
<?php vl_footer(); ?>
