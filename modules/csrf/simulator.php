<?php
declare(strict_types=1);

require_once __DIR__ . '/../_demo.php';

vl_header('CSRF Simulator', 'CSRF: external simulator', 'index.php', 'CSRF module');
?>
  <header class="page-head">
    <div class="page-head-copy">
      <h1>Simulated third-party page</h1>
      <p class="lead">
        Simulates an external website visited while you remain signed in to VulnerableLab. It submits a hidden POST form without knowing your session CSRF token.
      </p>
    </div>
    <span class="badge badge-amber">Simulated external origin</span>
  </header>

  <div class="mode-bar">
    <div class="tabs">
      <a class="tab" href="vulnerable.php">Vulnerable</a>
      <a class="tab" href="secure.php">Fixed</a>
      <a class="tab active-info" href="simulator.php">External simulator</a>
    </div>
  </div>

  <div class="panels panels-2">
    <section class="panel">
      <div class="panel-head">
        <h2>Target: vulnerable.php</h2>
        <span class="badge badge-vuln">No token</span>
      </div>
      <p class="hint">
        Submits a hidden form that sets <code>maintenance_mode=on</code> and changes the alert email to <code>external@example.local</code>.
      </p>
      <form method="POST" action="vulnerable.php">
        <input type="hidden" name="maintenance_mode" value="on">
        <input type="hidden" name="alert_email" value="external@example.local">
        <input type="hidden" name="from_simulator" value="1">
        <button class="button danger full" type="submit">Send POST to vulnerable.php</button>
      </form>
    </section>

    <section class="panel">
      <div class="panel-head">
        <h2>Target: secure.php</h2>
        <span class="badge badge-secure">Token required</span>
      </div>
      <p class="hint">
        Submits the exact same fields with a forged token to <code>secure.php</code>. The server rejects it with <code>403</code>.
      </p>
      <form method="POST" action="secure.php">
        <input type="hidden" name="maintenance_mode" value="on">
        <input type="hidden" name="alert_email" value="external@example.local">
        <input type="hidden" name="csrf_token" value="forged_token_without_session_access">
        <button class="button success-btn full" type="submit">Send POST to secure.php</button>
      </form>
    </section>
  </div>

  <section class="explain">
    <h2>Hidden form markup</h2>
    <pre><code>&lt;form method="POST" action="http://localhost/VulnerableLab/modules/csrf/vulnerable.php"&gt;
  &lt;input type="hidden" name="maintenance_mode" value="on"&gt;
  &lt;input type="hidden" name="alert_email" value="external@example.local"&gt;
  &lt;button type="submit"&gt;Harmless-looking button&lt;/button&gt;
&lt;/form&gt;</code></pre>
    <p class="hint">
      The browser automatically attaches the <code>localhost</code> session cookie. Because of the Same-Origin Policy, the external page cannot read <code>$_SESSION['csrf_token']</code>.
    </p>
  </section>
<?php vl_footer(); ?>
