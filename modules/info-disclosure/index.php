<?php
declare(strict_types=1);

require_once __DIR__ . '/../../config/database.php';
require_once __DIR__ . '/../../includes/layout.php';

$mode = ($_GET['mode'] ?? 'vulnerable') === 'secure' ? 'secure' : 'vulnerable';
$vulnerable = ($mode === 'vulnerable');

$sentHeaders = [];
if ($vulnerable) {
    $debugHeaders = [
        'X-Debug-Mode' => 'enabled (display_errors=1)',
        'X-Internal-Node' => 'app-lab-01.internal.local',
        'X-Runtime-Version' => 'PHP/' . PHP_VERSION,
        'X-Database-Engine' => 'MySQL 8.x (pdo_mysql)',
    ];
    foreach ($debugHeaders as $k => $v) {
        header("{$k}: {$v}");
        $sentHeaders[$k] = $v;
    }
} else {
    header_remove('X-Powered-By');
    $safeHeaders = [
        'X-Content-Type-Options' => 'nosniff',
        'X-Frame-Options' => 'DENY',
        'Referrer-Policy' => 'no-referrer',
    ];
    foreach ($safeHeaders as $k => $v) {
        header("{$k}: {$v}");
        $sentHeaders[$k] = $v;
    }
}

$lookupId = (string) ($_GET['user_id'] ?? '');
$lookupData = null;
$lookupError = '';
$lookupRefCode = '';
$verboseLeak = false;

if ($lookupId !== '') {
    if ($vulnerable) {
        try {
            if (!ctype_digit($lookupId)) {
                $pdo->query("SELECT id, nombre, correo FROM usuarios_demo WHERE id = {$lookupId} AND debug_flag = 1");
            } else {
                $stmt = $pdo->prepare('SELECT id, nombre, correo, created_at FROM usuarios_demo WHERE id = ?');
                $stmt->execute([(int) $lookupId]);
                $lookupData = $stmt->fetch(PDO::FETCH_ASSOC);
                if (!$lookupData) {
                    throw new RuntimeException(
                        "Record not found in table 'usuarios_demo' (DB: vulnerablelab, host: 127.0.0.1) for id={$lookupId}."
                    );
                }
            }
        } catch (Throwable $e) {
            $verboseLeak = true;
            $lookupError = "Uncaught exception: " . get_class($e) . "\n"
                . "Message: " . $e->getMessage() . "\n"
                . "File: " . $e->getFile() . " (line " . $e->getLine() . ")\n"
                . "Runtime: PHP " . PHP_VERSION . " / " . PHP_OS_FAMILY . "\n"
                . "Stack trace:\n" . $e->getTraceAsString();
        }
    } else {
        $lookupRefCode = 'ERR-' . strtoupper(bin2hex(random_bytes(3)));
        if (!ctype_digit($lookupId)) {
            http_response_code(400);
            $lookupError = "Invalid request. Reference code: {$lookupRefCode}.";
        } else {
            $stmt = $pdo->prepare('SELECT id, nombre, correo FROM usuarios_demo WHERE id = ?');
            $stmt->execute([(int) $lookupId]);
            $lookupData = $stmt->fetch(PDO::FETCH_ASSOC);
            if (!$lookupData) {
                http_response_code(404);
                $lookupError = "The requested resource could not be found. Reference code: {$lookupRefCode}.";
            }
        }
    }
}

$view = (string) ($_GET['view'] ?? '');
$resourceOutput = '';
$resourceBlocked = false;

if ($view === 'env-backup') {
    if ($vulnerable) {
        $resourceOutput = "# FICTIONAL SIMULATED FILE: .env.bak (exposed by misconfiguration)\n"
            . "APP_ENV=staging\n"
            . "APP_DEBUG=true\n"
            . "DB_HOST=127.0.0.1\n"
            . "DB_DATABASE=vulnerablelab\n"
            . "DB_USERNAME=lab_demo_user\n"
            . "DB_PASSWORD=DEMO_FICTIONAL_PASSWORD_2026\n"
            . "INTERNAL_WEBHOOK_SECRET=whsec_fictional_99182736\n"
            . "BACKUP_BUCKET=s3://lab-mock-backups";
    } else {
        http_response_code(404);
        $resourceBlocked = true;
        $resourceOutput = '404 Not Found: resource unavailable.';
    }
} elseif ($view === 'diagnostics') {
    if ($vulnerable) {
        $extensions = implode(', ', array_slice(get_loaded_extensions(), 0, 12));
        $resourceOutput = json_encode([
            'status' => 'debug_endpoint_exposed',
            'php_version' => PHP_VERSION,
            'os' => PHP_OS_FAMILY,
            'document_root_demo' => 'VulnerableLab/modules/info-disclosure',
            'sample_extensions' => $extensions,
            'session_save_handler' => ini_get('session.save_handler'),
            'display_errors' => ini_get('display_errors'),
            'internal_admin_route' => '/internal-admin-panel-mock',
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE);
    } else {
        http_response_code(404);
        $resourceBlocked = true;
        $resourceOutput = '404 Not Found: diagnostic endpoint disabled.';
    }
}

vl_header('Information Disclosure', 'Module 08: Information Disclosure');
?>
  <header class="page-head">
    <div class="page-head-copy">
      <h1>Exposure of errors, metadata, and backups</h1>
      <p class="lead">
        Identify how verbose stack traces, debug HTTP headers, forgotten HTML comments, and exposed backup endpoints leak internal server details.
      </p>
    </div>
    <span class="page-head-meta">08 / 08</span>
  </header>

  <div class="mode-bar">
    <div class="tabs">
      <a class="tab <?= $vulnerable ? 'active-vuln' : '' ?>" href="?mode=vulnerable">Vulnerable</a>
      <a class="tab <?= !$vulnerable ? 'active-secure' : '' ?>" href="?mode=secure">Fixed</a>
    </div>
    <span class="badge <?= $vulnerable ? 'badge-vuln' : 'badge-secure' ?>">
      <?= $vulnerable ? 'Verbose errors and debug exposed' : 'Generic errors and clean headers' ?>
    </span>
  </div>

  <?php if ($vulnerable): ?>
  <!-- TODO (VULNERABLE DEMO): remove before deploy: temporary account support-debug@lab.local / fictional key: DebugLab#2026 -->
  <!-- SIMULATED INTERNAL NOTE: diagnostic endpoint active at ?mode=vulnerable&view=diagnostics and backup at ?mode=vulnerable&view=env-backup -->
  <?php endif; ?>

  <section class="panel">
    <div class="panel-head">
      <h2>1. Error handling and Stack Traces</h2>
      <span class="badge <?= $vulnerable ? 'badge-vuln' : 'badge-secure' ?>">
        <?= $vulnerable ? 'Exception and trace exposed' : 'Generic error with reference ID' ?>
      </span>
    </div>

    <form method="get">
      <input type="hidden" name="mode" value="<?= h($mode) ?>">
      <label for="user_id">Lookup demo user by ID</label>
      <div class="inline-field">
        <input id="user_id" name="user_id" value="<?= h($lookupId) ?>" placeholder="1, 999, or abc">
        <button class="button" type="submit">Lookup</button>
      </div>
    </form>

    <div class="payload-list">
      <a class="payload-chip" href="?mode=<?= h($mode) ?>&user_id=1">user_id=1 (valid)</a>
      <a class="payload-chip" href="?mode=<?= h($mode) ?>&user_id=999">user_id=999 (missing)</a>
      <a class="payload-chip" href="?mode=<?= h($mode) ?>&user_id=abc">user_id=abc (trigger exception)</a>
    </div>

    <?php if (is_array($lookupData) && $lookupData): ?>
      <div class="result success">
        <strong>User found</strong>
        <p><?= h($lookupData['nombre']) ?> (<code><?= h($lookupData['correo']) ?></code>)</p>
      </div>
    <?php elseif ($lookupError !== ''): ?>
      <div class="result <?= $verboseLeak ? 'exploit' : 'neutral' ?>">
        <strong><?= $verboseLeak ? 'Information leaked in error response' : 'Controlled response' ?></strong>
        <pre><?= h($lookupError) ?></pre>
      </div>
    <?php endif; ?>
  </section>

  <div class="panels panels-2">
    <section class="panel">
      <h2>2. Response HTTP headers</h2>
      <p class="hint">
        Also inspectable in browser DevTools (Network tab):
      </p>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Header</th>
              <th>Value</th>
            </tr>
          </thead>
          <tbody>
            <?php foreach ($sentHeaders as $hName => $hVal): ?>
              <tr>
                <td><code><?= h($hName) ?></code></td>
                <td class="measured"><?= h($hVal) ?></td>
              </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </div>
      <p class="hint">
        <?= $vulnerable
            ? 'Vulnerable mode leaks PHP version, database engine, and internal server names.'
            : 'Fixed mode strips stack details (header_remove X-Powered-By) and adds hardening headers.' ?>
      </p>
    </section>

    <section class="panel">
      <div class="panel-head">
        <h2>3. HTML comments and backups</h2>
        <span class="badge <?= $vulnerable ? 'badge-vuln' : 'badge-secure' ?>">
          <?= $vulnerable ? 'Internal comments in HTML' : 'Clean HTML' ?>
        </span>
      </div>

      <p class="hint">
        View page source (<code>Ctrl + U</code>) to inspect <code>&lt;!-- TODO --&gt;</code> comments, or test these simulated endpoints:
      </p>
      <div class="payload-list">
        <a class="payload-chip" href="?mode=<?= h($mode) ?>&view=env-backup">Simulate /.env.bak</a>
        <a class="payload-chip" href="?mode=<?= h($mode) ?>&view=diagnostics">Simulate /debug/status</a>
      </div>

      <?php if ($resourceOutput !== ''): ?>
        <div class="result <?= $resourceBlocked ? 'success' : 'exploit' ?>">
          <strong><?= $resourceBlocked ? 'Resource protected' : 'Fictional sensitive info exposed' ?></strong>
          <pre><?= h($resourceOutput) ?></pre>
        </div>
      <?php endif; ?>
    </section>
  </div>

  <?php
  vl_code_compare(
      "// Vulnerable: exposes raw exceptions, traces, and internal headers\n"
      . "ini_set('display_errors', '1');\n"
      . "header('X-Runtime-Version: PHP/' . PHP_VERSION);\n"
      . "catch (Throwable \$e) {\n"
      . "    echo \$e->getMessage() . \$e->getTraceAsString();\n"
      . "}",
      "// Fixed: logs privately and returns a generic error + reference ID\n"
      . "ini_set('display_errors', '0');\n"
      . "header_remove('X-Powered-By');\n"
      . "catch (Throwable \$e) {\n"
      . "    \$ref = bin2hex(random_bytes(4));\n"
      . "    error_log(\"[\$ref] \" . \$e->getMessage());\n"
      . "    http_response_code(500);\n"
      . "    echo \"Internal error. Reference: \$ref\";\n"
      . "}"
  );
  ?>

  <section class="explain">
    <h2>Checklist to prevent Information Disclosure</h2>
    <ol>
      <li>Disable <code>display_errors</code> and <code>expose_php</code> in production; send exception details only to private server logs.</li>
      <li>Remove comments containing credentials, internal paths, or <code>TODO</code> notes before publishing templates or source files.</li>
      <li>Block web access to config and backup files (<code>.env</code>, <code>.git/</code>, <code>*.bak</code>, <code>*.sql</code>) in Apache/Nginx rules.</li>
      <li>Disable diagnostic pages (<code>phpinfo()</code>, debug endpoints) outside isolated local environments.</li>
    </ol>
  </section>

  <aside class="notice">
    <strong>Fictional data:</strong> all credentials, secrets, and hostnames shown in vulnerable mode are completely invented for this lab.
  </aside>
<?php vl_footer(); ?>
