<?php
declare(strict_types=1);

require_once __DIR__ . '/../../config/lab.php';
require_once __DIR__ . '/../../includes/layout.php';

vl_header('DOM-based XSS (Fixed)', 'XSS: DOM fixed', 'index.php', 'XSS module');
?>
  <header class="page-head">
    <div class="page-head-copy">
      <h1>Safe greeting with textContent</h1>
      <p class="lead">
        JavaScript still reads <code>location.hash</code>, but writes the value with <code>textContent</code> so the browser always renders literal text.
      </p>
    </div>
    <span class="badge badge-secure">Sink: textContent</span>
  </header>

  <div class="mode-bar">
    <div class="tabs">
      <a class="tab" href="dom-vulnerable.php">DOM vulnerable</a>
      <a class="tab active-secure" href="dom-secure.php">DOM fixed</a>
    </div>
    <span class="badge badge-secure">Safe DOM write</span>
  </div>

  <section class="panel">
    <label for="msg">Message in URL fragment (<code>#…</code>)</label>
    <input id="msg" placeholder="Type a name or HTML tag to verify protection…">
    <div class="btn-row">
      <button type="button" class="button" onclick="applyHash()">Apply to fragment</button>
      <button type="button" class="button secondary" onclick="testExample('Visitor')">Plain text</button>
      <button type="button" class="payload-chip" onclick="testExample('<mark>Shown as literal text</mark>')">&lt;mark&gt; neutralized</button>
    </div>

    <div class="result success">
      <strong>Safe client-side output</strong>
      <p id="dom-output">(No # fragment parameter yet)</p>
    </div>
  </section>

  <?php
  vl_code_compare(
      "document.getElementById('dom-output').innerHTML = 'Hello, ' + raw;",
      "document.getElementById('dom-output').textContent = 'Hello, ' + raw;"
  );
  ?>

  <aside class="notice">
    <strong>Mitigation:</strong> avoid dangerous DOM sinks like <code>innerHTML</code>, <code>outerHTML</code>, or <code>document.write()</code> with URL or user data; prefer <code>textContent</code> and <code>document.createElement()</code>.
  </aside>

<script>
function renderFromHash() {
  const raw = location.hash ? decodeURIComponent(location.hash.slice(1)) : '';
  const target = document.getElementById('dom-output');
  const input = document.getElementById('msg');
  if (raw !== '') {
    input.value = raw;
    target.textContent = 'Hello, ' + raw;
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
