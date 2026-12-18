<?php
declare(strict_types=1);

require_once __DIR__ . '/../_demo.php';

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

$message = '';
$messageType = 'neutral';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && (isset($_POST['maintenance_mode']) || isset($_POST['alert_email']))) {
    $submittedToken = (string) ($_POST['csrf_token'] ?? '');

    if (!hash_equals((string) $_SESSION['csrf_token'], $submittedToken)) {
        http_response_code(403);
        $message = '403 Forbidden: request rejected because the CSRF token is missing or does not match the active session.';
        $messageType = 'error';
    } else {
        $changes = [];

        if (isset($_POST['maintenance_mode']) && in_array($_POST['maintenance_mode'], ['on', 'off'], true)) {
            $stmt = $pdo->prepare(
                "UPDATE lab_settings SET setting_value = ? WHERE setting_name = 'maintenance_mode'"
            );
            $stmt->execute([$_POST['maintenance_mode']]);
            $changes[] = 'maintenance_mode=' . $_POST['maintenance_mode'];
        }

        if (isset($_POST['alert_email'])) {
            $emailVal = trim((string) $_POST['alert_email']);
            if ($emailVal !== '' && filter_var($emailVal, FILTER_VALIDATE_EMAIL)) {
                $stmt = $pdo->prepare(
                    "UPDATE lab_settings SET setting_value = ? WHERE setting_name = 'alert_email'"
                );
                $stmt->execute([$emailVal]);
                $changes[] = 'alert_email=' . $emailVal;
            }
        }

        if ($changes) {
            $log = $pdo->prepare('INSERT INTO lab_audit_logs (actor, action, details) VALUES (?, ?, ?)');
            $log->execute([$currentUser['username'], 'CONFIG_FIXED_CSRF', implode(', ', $changes)]);

            $_SESSION['csrf_token'] = bin2hex(random_bytes(32));

            $message = 'Settings updated after CSRF validation (' . implode(', ', $changes) . '). The token has been rotated.';
            $messageType = 'success';
        } else {
            $message = 'No valid values were submitted.';
            $messageType = 'warning';
        }
    }
}

$settings = $pdo->query('SELECT setting_name, setting_value FROM lab_settings')->fetchAll(PDO::FETCH_KEY_PAIR);
$maintenance = $settings['maintenance_mode'] ?? 'off';
$alertEmail = $settings['alert_email'] ?? 'security@lab.local';

vl_header('CSRF (Fixed)', 'CSRF: fixed version', 'index.php', 'CSRF module');
?>
  <header class="page-head">
    <div class="page-head-copy">
      <h1>Synchronizer Token protected form</h1>
      <p class="lead">
        The server generates a secret token with <code>random_bytes(32)</code>, compares it in constant time via <code>hash_equals()</code>, and rotates it after each valid update.
      </p>
    </div>
    <span class="badge badge-secure">Protection active</span>
  </header>

  <?php vl_identity_bar('secure.php'); ?>

  <div class="mode-bar">
    <div class="tabs">
      <a class="tab" href="vulnerable.php">Vulnerable</a>
      <a class="tab active-secure" href="secure.php">Fixed</a>
      <a class="tab" href="simulator.php">External simulator</a>
    </div>
    <span class="measured">maintenance_mode=<?= h((string) $maintenance) ?></span>
  </div>

  <section class="panel">
    <div class="panel-head">
      <h2>System configuration</h2>
      <code><?= h($alertEmail) ?></code>
    </div>

    <p class="hint">Active session CSRF token (shown here for educational inspection): <code><?= h($_SESSION['csrf_token']) ?></code></p>

    <?php if ($message !== ''): ?>
      <div class="result <?= h($messageType) ?>">
        <strong><?= h($message) ?></strong>
      </div>
    <?php endif; ?>

    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= h($_SESSION['csrf_token']) ?>">

      <div class="form-grid">
        <div>
          <label for="maintenance_mode">Maintenance mode</label>
          <select id="maintenance_mode" name="maintenance_mode">
            <option value="on" <?= $maintenance === 'on' ? 'selected' : '' ?>>Enabled (on)</option>
            <option value="off" <?= $maintenance === 'off' ? 'selected' : '' ?>>Disabled (off)</option>
          </select>
        </div>
        <div>
          <label for="alert_email">Alert email</label>
          <input id="alert_email" name="alert_email" type="email" value="<?= h($alertEmail) ?>" required>
        </div>
      </div>

      <button class="button full" type="submit">Save configuration</button>
    </form>

    <div class="btn-row">
      <a class="button secondary sm" href="simulator.php">Test defense from simulator</a>
    </div>
  </section>

  <?php
  vl_code_compare(
      "// Vulnerable: no token\n"
      . "<form method=\"POST\" action=\"vulnerable.php\">\n"
      . "  <input name=\"maintenance_mode\" value=\"on\">\n"
      . "</form>",
      "// Fixed: per-session token + SameSite cookie\n"
      . "\$_SESSION['csrf_token'] = bin2hex(random_bytes(32));\n"
      . "if (!hash_equals(\$_SESSION['csrf_token'], \$_POST['csrf_token'] ?? '')) {\n"
      . "    http_response_code(403);\n"
      . "    exit;\n"
      . "}"
  );
  ?>

  <aside class="notice">
    <strong>Defense in depth:</strong> combine anti-CSRF tokens with <code>SameSite=Lax</code> or <code>SameSite=Strict</code> session cookies and verify <code>Origin</code>/<code>Referer</code> headers on sensitive endpoints.
  </aside>
<?php vl_footer(); ?>
