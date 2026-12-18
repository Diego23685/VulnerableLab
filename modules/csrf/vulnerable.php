<?php
declare(strict_types=1);

require_once __DIR__ . '/../_demo.php';

$message = '';
$messageType = 'neutral';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && (isset($_POST['maintenance_mode']) || isset($_POST['alert_email']))) {
    $fromSimulator = isset($_POST['from_simulator']);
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
        $log->execute([
            $currentUser['username'],
            $fromSimulator ? 'CSRF_FORGED_CHANGE' : 'CONFIG_VULNERABLE',
            implode(', ', $changes),
        ]);

        if ($fromSimulator) {
            $message = 'CSRF succeeded on vulnerable endpoint: the request from the external simulator modified settings (' . implode(', ', $changes) . ') with no CSRF token.';
            $messageType = 'exploit';
        } else {
            $message = 'Settings updated (' . implode(', ', $changes) . ') without CSRF verification.';
            $messageType = 'success';
        }
    }
}

$settings = $pdo->query('SELECT setting_name, setting_value FROM lab_settings')->fetchAll(PDO::FETCH_KEY_PAIR);
$maintenance = $settings['maintenance_mode'] ?? 'off';
$alertEmail = $settings['alert_email'] ?? 'security@lab.local';

vl_header('CSRF (Vulnerable)', 'CSRF: vulnerable version', 'index.php', 'CSRF module');
?>
  <header class="page-head">
    <div class="page-head-copy">
      <h1>Settings update without a CSRF token</h1>
      <p class="lead">
        This endpoint relies solely on the browser's session cookie and never checks an anti-CSRF token on POST requests.
      </p>
    </div>
    <span class="badge badge-vuln">Protection disabled</span>
  </header>

  <?php vl_identity_bar('vulnerable.php'); ?>

  <div class="mode-bar">
    <div class="tabs">
      <a class="tab active-vuln" href="vulnerable.php">Vulnerable</a>
      <a class="tab" href="secure.php">Fixed</a>
      <a class="tab" href="simulator.php">External simulator</a>
    </div>
    <span class="measured">maintenance_mode=<?= h((string) $maintenance) ?></span>
  </div>

  <section class="panel">
    <div class="panel-head">
      <h2>System configuration</h2>
      <code><?= h($alertEmail) ?></code>
    </div>

    <?php if ($message !== ''): ?>
      <div class="result <?= h($messageType) ?>">
        <strong><?= h($message) ?></strong>
      </div>
    <?php endif; ?>

    <form method="POST">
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
      <a class="button secondary sm" href="simulator.php">Open external simulator</a>
    </div>
  </section>

  <?php
  vl_code_compare(
      "// Vulnerable: processes any POST without a verifiable token\n"
      . "if (\$_SERVER['REQUEST_METHOD'] === 'POST') {\n"
      . "    \$stmt = \$pdo->prepare('UPDATE lab_settings SET setting_value = ? ...');\n"
      . "    \$stmt->execute([\$_POST['maintenance_mode']]);\n"
      . "}",
      "// Fixed: validates a per-session cryptographic token with hash_equals()\n"
      . "\$submitted = \$_POST['csrf_token'] ?? '';\n"
      . "if (!hash_equals(\$_SESSION['csrf_token'], \$submitted)) {\n"
      . "    http_response_code(403);\n"
      . "    exit('Invalid CSRF token');\n"
      . "}"
  );
  ?>
<?php vl_footer(); ?>
