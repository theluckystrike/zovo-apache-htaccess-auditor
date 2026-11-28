# Apache & .htaccess Auditor for VS Code

Inspect `.htaccess`, `httpd.conf`, `apache2.conf`, `httpd-vhosts.conf`, `httpd-ssl.conf` and `apache.conf` files in VS Code with zero network calls. Apache HTTP Server and PHP `.htaccess` files often hide `Options +Indexes` directory listings, `AllowOverride All`, `ServerTokens Full` version leaks, `TraceEnable On`, `ProxyRequests On` open proxies, weak `SSLProtocol` or `SSLCipherSuite` settings, wildcard `Access-Control-Allow-Origin *` headers, cleartext `ProxyPass http://` upstreams, risky `php_flag display_errors on` directives and open `RewriteRule` redirects. This extension parses Apache configs statically in plain JavaScript without running httpd or cloud services.

![Apache & .htaccess Auditor showing directives, blocks, headers and security findings](https://github.com/theluckystrike/zovo-apache-htaccess-auditor/raw/HEAD/images/screenshot.png)

## What it opens

- Per-directory Apache rules (`.htaccess`).
- Core Apache server configs (`httpd.conf`, `apache2.conf`, `apache.conf`).
- VirtualHost and TLS configs (`httpd-vhosts.conf`, `httpd-ssl.conf`).

## The free part

- Summary bar: shows config format, block count, directive count, rewrite/header count and security findings.
- Config table: lists every parsed directive with enclosing `<VirtualHost>` or `<Directory>` scope, arguments and risk status.
- Blocks view: lists `<VirtualHost>`, `<Directory>`, `<Location>`, `<FilesMatch>` and `<IfModule>` blocks with line ranges and directive counts.
- Headers & Rewrites view: lists `Header`, `RewriteRule`, `RewriteCond`, `ProxyPass` and TLS directives in one table.
- Hygiene & Findings view: flags `Options +Indexes`, `AllowOverride All`, `ServerTokens Full`, `ServerSignature On`, `TraceEnable On`, `ProxyRequests On`, legacy `SSLProtocol` (`SSLv3`, `TLSv1`, `TLSv1.1`), weak `SSLCipherSuite`, wildcard CORS headers, cleartext `ProxyPass http://`, dangerous `php_flag` settings and hardcoded user paths.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown security and TLS audit for one Apache config or a folder, compare two Apache or `.htaccess` configs in Markdown, or export Markdown and CSV directive inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Production Apache virtual hosts and PHP `.htaccess` files mix nested `<Directory>` overrides, `mod_rewrite` rules, `mod_headers` policies and TLS directives across hundreds of lines. A local auditor puts directory exposure, open proxies, weak TLS and header gaps on one screen without running `apachectl`.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-apache-htaccess-auditor/](https://vscode.zovo.one/extensions/zovo-apache-htaccess-auditor/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), check team licensing at [vscode.zovo.one/enterprise/](https://vscode.zovo.one/enterprise/), or view [Zovo Pro](https://vscode.zovo.one/pro/).

Related offline Zovo tools: [Nginx Config Inspector](https://open-vsx.org/extension/zovo/zovo-nginx-config), [Caddyfile Config Viewer](https://open-vsx.org/extension/zovo/zovo-caddyfile-viewer), [HAProxy Config Viewer](https://open-vsx.org/extension/zovo/zovo-haproxy-viewer).
