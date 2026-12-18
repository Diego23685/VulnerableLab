<?php
declare(strict_types=1);

require_once __DIR__ . '/../../config/lab.php';
require_once __DIR__ . '/../../includes/layout.php';

vl_header('DOM-based XSS (Vulnerable)', 'XSS: DOM vulnerable', 'index.php', 'XSS module');
?>
  <header class="page-head">
    <div class="page-head-copy">
      <h1>Client-side dynamic greeting</h1>
      <p class="lead">
        PHP never processes this input: browser JavaScript reads <code>location.hash</code> and writes it directly to <code>innerHTML</code>.
      </p>
    </div>
    <span class="badge badge-vuln">Sink: innerHTML</span>
  </header>

  <div class="mode-bar">
    <div class="tabs">
      <a class="tab active-vuln" href="dom-vulnerable.php">DOM vulnerable</a>
      <a class="tab" href="dom-secure.php">DOM fixed</a>
    </div>
    <span class="badge badge-vuln">Unsanitized client sink</span>
  </div>

  <section class="panel">
    <label for="msg">Message in URL fragment (<code>#…</code>)</label>
    <input id="msg" placeholder="Type a name or sample markup…">
    <div class="btn-row">
      <button type="button" class="button" onclick="applyHash()">Apply to fragment</button>
      <button type="button" class="button secondary" onclick="testExample('Visitor')">Plain text</button>
      <button type="button" class="payload-chip" onclick="testExample('<mark>Rendered via innerHTML</mark>')">&lt;mark&gt; in DOM</button>
    </div>

    <div class="result error">
      <strong>Client-side JavaScript output</strong>
      <p id="dom-output">(No # fragment parameter yet)</p>
    </div>
  </section>

  <?php
  vl_code_compare(
      "// Vulnerable: innerHTML parses HTML markup\n"
      . "const raw = decodeURIComponent(location.hash.slice(1));\n"
      . "document.getElementById('dom-output').innerHTML = 'Hello, ' + raw;",
      "// Fixed: textContent inserts literal text safely\n"
      . "const raw = decodeURIComponent(location.hash.slice(1));\n"
      . "document.getElementById('dom-output').textContent = 'Hello, ' + raw;"
  );
  ?>

  <aside class="notice">
    <strong>Key takeaway:</strong> anything after <code>#</code> is never sent to the HTTP server, so server-only filters cannot catch it. Defense must live in client-side JavaScript.
  </aside>

<script>
function renderFromHash() {
  const raw = location.hash ? decodeURIComponent(location.hash.slice(1)) : '';
  const target = document.getElementById('dom-output');
  const input = document.getElementById('msg');
  if (raw !== '') {
    input.value = raw;
    target.innerHTML = 'Hello, ' + raw;
  } else {
    target.textContent = '(No # fragment parameter yet)';
  }
}

function applyHash() {
  const val = document.getElementById('msg').value;
  location.hash = encodeURIComponent(val);
}

function testExample(val) {
  document.getElementById('msg').value = val;
  applyHash();
}

window.addEventListener('hashchange', renderFromHash);
renderFromHash();
</script>
<?php vl_footer(); ?>
