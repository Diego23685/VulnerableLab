<?php
declare(strict_types=1);

require_once __DIR__ . '/../_demo.php';

$settings = $pdo->query('SELECT setting_name, setting_value FROM lab_settings')->fetchAll(PDO::FETCH_KEY_PAIR);
$maintenance = $settings['maintenance_mode'] ?? 'off';
$alertEmail = $settings['alert_email'] ?? 'security@lab.local';

vl_header('CSRF Lab', 'Module 05: CSRF');
?>
  <header class="page-head">
    <div class="page-head-copy">
      <h1>Cross-Site Request Forgery (CSRF) protection</h1>
      <p class="lead">
        Observe how an external website can submit state-changing POST forms using your active session cookie when the server does not require an anti-CSRF token.
      </p>
    </div>
    <span class="page-head-meta">05 / 08</span>
  </header>

  <?php vl_identity_bar('index.php'); ?>

  <section class="panels panels-2" aria-label="Current configuration state">
    <div class="pane">
      <div class="panel-head">
        <h2>Maintenance mode</h2>
        <span class="badge <?= $maintenance === 'on' ? 'badge-amber' : 'badge-secure' ?>">
          <?= h((string) $maintenance) ?>
        </span>
      </div>
      <p class="hint">Stored in <code>lab_settings.maintenance_mode</code>.</p>
    </div>
    <div class="pane">
      <div class="panel-head">
        <h2>Alert email</h2>
        <code><?= h($alertEmail) ?></code>
      </div>
      <p class="hint">Stored in <code>lab_settings.alert_email</code>.</p>
    </div>
  </section>

  <section class="module-grid cols-3" aria-label="CSRF exercises">
    <article class="module-card">
      <div class="module-card-top">
        <h3>No CSRF token</h3>
        <span class="badge badge-vuln">Vulnerable</span>
      </div>
      <p>Accepts POST requests from any origin as long as a valid session cookie is attached.</p>
      <div><a class="button sm" href="vulnerable.php">Open vulnerable version</a></div>
    </article>

    <article class="module-card">
      <div class="module-card-top">
        <h3>With CSRF token</h3>
        <span class="badge badge-secure">Fixed</span>
      </div>
      <p>Validates a cryptographic token using <code>hash_equals()</code> and rotates it after each update.</p>
      <div><a class="button secondary sm" href="secure.php">Open fixed version</a></div>
    </article>

    <article class="module-card">
      <div class="module-card-top">
        <h3>External site simulator</h3>
        <span class="badge badge-amber">Simulator</span>
      </div>
      <p>Sends a hidden cross-site POST form without a valid token against both endpoints to compare outcomes.</p>
      <div><a class="button secondary sm" href="simulator.php">Open simulator</a></div>
    </article>
  </section>

  <section class="explain">
    <h2>Recommended walkthrough</h2>
    <ol>
      <li>Open the vulnerable endpoint and note the current maintenance mode and alert email values.</li>
      <li>Open the external site simulator and trigger the forged POST against <code>vulnerable.php</code>: settings change without submitting the legitimate form.</li>
      <li>Send the exact same forged POST against <code>secure.php</code>: the server rejects it with <code>403 Forbidden</code>.</li>
    </ol>
  </section>
<?php vl_footer(); ?>
