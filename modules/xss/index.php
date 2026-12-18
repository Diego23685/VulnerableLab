<?php
declare(strict_types=1);

require_once __DIR__ . '/../../config/database.php';
require_once __DIR__ . '/../../includes/layout.php';

vl_header('Cross-Site Scripting', 'Module 02: Cross-Site Scripting');
?>
  <header class="page-head">
    <div class="page-head-copy">
      <h1>Cross-Site Scripting (XSS)</h1>
      <p class="lead">
        Compare Stored XSS, Reflected XSS, and DOM-based XSS alongside their fixed counterparts using contextual output encoding and safe DOM APIs.
      </p>
    </div>
    <span class="page-head-meta">02 / 08</span>
  </header>

  <section class="module-grid" aria-label="XSS lab variants">
    <article class="module-card">
      <div class="module-card-top">
        <h3>Stored XSS</h3>
        <span class="badge badge-vuln">Vulnerable</span>
      </div>
      <p>Comments are saved to MySQL and rendered in HTML without output encoding.</p>
      <div><a class="button sm" href="stored-vulnerable.php">Open lab</a></div>
    </article>

    <article class="module-card">
      <div class="module-card-top">
        <h3>Stored XSS (fixed)</h3>
        <span class="badge badge-secure">Fixed</span>
      </div>
      <p>Output encoded with <code>htmlspecialchars()</code> for UTF-8 HTML context.</p>
      <div><a class="button secondary sm" href="stored-secure.php">Open fixed version</a></div>
    </article>

    <article class="module-card">
      <div class="module-card-top">
        <h3>Reflected XSS</h3>
        <span class="badge badge-vuln">Vulnerable</span>
      </div>
      <p>The search parameter <code>q</code> is echoed directly into the HTML response.</p>
      <div><a class="button secondary sm" href="reflected-vulnerable.php">Open lab</a></div>
    </article>

    <article class="module-card">
      <div class="module-card-top">
        <h3>Reflected XSS (fixed)</h3>
        <span class="badge badge-secure">Fixed</span>
      </div>
      <p>The reflected query value is escaped before rendering in the document.</p>
      <div><a class="button secondary sm" href="reflected-secure.php">Open fixed version</a></div>
    </article>

    <article class="module-card">
      <div class="module-card-top">
        <h3>DOM-based XSS</h3>
        <span class="badge badge-vuln">Vulnerable</span>
      </div>
      <p>Client-side JavaScript reads <code>location.hash</code> and injects it via <code>innerHTML</code>.</p>
      <div><a class="button secondary sm" href="dom-vulnerable.php">Open lab</a></div>
    </article>

    <article class="module-card">
      <div class="module-card-top">
        <h3>DOM-based XSS (fixed)</h3>
        <span class="badge badge-secure">Fixed</span>
      </div>
      <p>Client-side JavaScript writes user content with <code>textContent</code> as literal text.</p>
      <div><a class="button secondary sm" href="dom-secure.php">Open fixed version</a></div>
    </article>
  </section>

  <section class="explain">
    <h2>Key differences between the three types</h2>
    <ul>
      <li><strong>Stored XSS:</strong> user input is persisted in the database and affects every visitor who loads the page.</li>
      <li><strong>Reflected XSS:</strong> the server reflects an HTTP request parameter immediately in the returned HTML.</li>
      <li><strong>DOM-based XSS:</strong> occurs entirely in the browser when client JavaScript writes untrusted data into dangerous sinks like <code>innerHTML</code>.</li>
    </ul>
  </section>

  <aside class="notice">
    <strong>Controlled testing:</strong> run experiments only in your local browser using harmless visual markup.
  </aside>
<?php vl_footer(); ?>
