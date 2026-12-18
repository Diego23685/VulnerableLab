# VulnerableLab

Hands-on web application security training environment built with **PHP and MySQL** for local execution on **Laragon**.

## Screenshots

### Lab Dashboard
![VulnerableLab Dashboard](docs/screenshots/dashboard.png)

### Interactive Lab & Code Comparison
![SQL Injection Lab](docs/screenshots/sqli-lab.png)

## Requirements
- Laragon with Apache/Nginx and MySQL running.
- PHP 8.2+ recommended (PHP 8.1+ compatible).
- `pdo_mysql` extension enabled.

## Local Installation (Laragon)
1. Place `VulnerableLab` inside `C:\laragon\www\`.
2. Start Laragon and click **Start All**.
3. Open `http://localhost/phpmyadmin` or HeidiSQL and import `database/vulnerablelab.sql`.
   - *Note:* on first connection, `config/schema.php` also automatically creates any missing tables with fictional seed data if an older `vulnerablelab` database already exists.
4. Review `config/database.php` and adjust MySQL credentials if needed.
5. Open `http://localhost/VulnerableLab/`.

## Fictional Lab Credentials
All demo accounts in `usuarios_demo` use the fictional password `Lab123!`:
- `admin@lab.local` / `Lab123!`
- `alice@lab.local` / `Lab123!`
- `bob@lab.local` / `Lab123!`

Simulated identities for IDOR, Broken Access Control, and CSRF:
- **Alice** (`role: user`, `id: 1`)
- **Bob** (`role: user`, `id: 2`)
- **Admin** (`role: admin`, `id: 3`)

## Included Modules (08 / 08)
1. **SQL Injection (`modules/sqli/index.php`)**:
   - Exercise A: Authentication bypass with live SQL query inspector vs. PDO prepared statements + `password_verify()`.
   - Exercise B: Catalog search (`sqli_products`) vulnerable concatenation vs. bound `LIKE` parameters.
2. **Cross-Site Scripting (`modules/xss/`)**:
   - Stored XSS (vulnerable and fixed, with a clear-comments button).
   - Reflected XSS (vulnerable and fixed).
   - DOM-based XSS (vulnerable `innerHTML` vs. safe `textContent`).
3. **IDOR (`modules/idor/index.php`)**:
   - Read and write ownership checks over fictional documents belonging to Alice, Bob, and Admin, returning `403` in fixed mode.
4. **Broken Access Control (`modules/access-control/index.php`)**:
   - Administrative console with role management and audit logs; demonstrates missing server-side RBAC and client-supplied role tampering vs. strict server-side authorization (`403 Forbidden`).
5. **CSRF (`modules/csrf/`)**:
   - Module hub (`index.php`), vulnerable endpoint (`vulnerable.php`), protected endpoint with rotating tokens and `hash_equals()` (`secure.php`), and a simulated third-party POST page (`simulator.php`).
6. **Session Security (`modules/session-security/index.php`)**:
   - Interactive Session Fixation (`?sid=...`), `session_regenerate_id(true)`, secure logout, and live JavaScript `document.cookie` inspector for `HttpOnly` and `SameSite`.
7. **Path Traversal (`modules/path-traversal/index.php`)**:
   - Confined file viewer (`files/public/` vs. `files/private/`) demonstrating relative path sequences and mitigation via allowlist, `basename()`, and `realpath()`.
8. **Information Disclosure (`modules/info-disclosure/index.php`)**:
   - Verbose errors and stack traces, debug HTTP headers, hidden HTML comments, and simulated backup/diagnostic endpoints compared against generic responses and clean headers.

## Environment Safety
- `config/lab.php` blocks any request not originating from `127.0.0.1` or `::1`.
- Do not configure port forwarding or public tunnels to this project.
- Never use real credentials or sensitive data.
- Vulnerable modes are intentionally insecure for strictly educational use.

## License
Distributed under the [MIT License](LICENSE).
