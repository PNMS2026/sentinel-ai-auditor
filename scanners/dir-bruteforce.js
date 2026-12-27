/**
 * Directory Bruteforcer — Scans for hidden files, directories,
 * backup files, config files, and admin panels.
 */

const axios = require('axios');
const https = require('https');
const { URL } = require('url');

class DirBruteforcer {
  constructor(options = {}) {
    this.timeout = options.timeout || 8000;
    this.userAgent = options.userAgent || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36';
    this.concurrency = options.concurrency || 10;

    // Comprehensive wordlist organized by category
    this.wordlist = {
      // Admin panels
      admin: [
        '/admin', '/admin/', '/administrator', '/admin/login', '/admin/index',
        '/admin-panel', '/cpanel', '/wp-admin', '/wp-login.php', '/wp-admin/admin-ajax.php',
        '/admin/dashboard', '/dashboard', '/panel', '/manage', '/management',
        '/adminpanel', '/admin1', '/admin2', '/admin_area', '/admin_page',
        '/administrator/index', '/moderator', '/webadmin', '/siteadmin',
        '/user/login', '/login', '/signin', '/auth/login', '/account/login'
      ],

      // Configuration files
      config: [
        '/.env', '/.env.local', '/.env.production', '/.env.development', '/.env.backup',
        '/config.php', '/config.yml', '/config.yaml', '/config.json', '/config.xml',
        '/configuration.php', '/settings.php', '/settings.json', '/settings.yml',
        '/wp-config.php', '/wp-config.php.bak', '/wp-config.php.old', '/wp-config.php.save',
        '/web.config', '/application.properties', '/application.yml',
        '/database.yml', '/database.json', '/db.php', '/db_config.php',
        '/appsettings.json', '/appsettings.Development.json',
        '/.htaccess', '/.htpasswd', '/php.ini', '/.user.ini',
        '/Dockerfile', '/docker-compose.yml', '/docker-compose.yaml',
        '/Makefile', '/Gruntfile.js', '/Gulpfile.js', '/webpack.config.js',
        '/package.json', '/composer.json', '/Gemfile', '/requirements.txt',
        '/nginx.conf', '/httpd.conf', '/server.conf'
      ],

      // Source code / version control
      vcs: [
        '/.git/HEAD', '/.git/config', '/.git/index', '/.git/COMMIT_EDITMSG',
        '/.gitignore', '/.gitattributes',
        '/.svn/entries', '/.svn/wc.db',
        '/.hg/store', '/.hg/dirstate',
        '/.bzr/README', '/CVS/Root',
        '/CHANGELOG.md', '/CHANGELOG.txt', '/CHANGES.txt', '/VERSION',
        '/README.md', '/README.txt', '/TODO.md', '/TODO.txt',
        '/LICENSE', '/LICENSE.md', '/LICENSE.txt'
      ],

      // Backup files
      backups: [
        '/backup', '/backup.zip', '/backup.tar.gz', '/backup.sql', '/backup.sql.gz',
        '/db.sql', '/database.sql', '/dump.sql', '/data.sql',
        '/site.zip', '/site.tar.gz', '/www.zip', '/html.zip',
        '/backup.bak', '/old', '/temp', '/tmp',
        '/index.php.bak', '/index.php.old', '/index.html.bak',
        '/web.config.old', '/web.config.bak',
        '/.DS_Store', '/Thumbs.db', '/desktop.ini'
      ],

      // API & Documentation
      api: [
        '/api', '/api/', '/api/v1', '/api/v2', '/api/v3',
        '/api/docs', '/api-docs', '/api/swagger', '/swagger', '/swagger-ui',
        '/swagger.json', '/swagger.yaml', '/openapi.json', '/openapi.yaml',
        '/graphql', '/graphiql', '/graphql/console',
        '/api/health', '/api/status', '/api/info', '/api/version',
        '/api/users', '/api/admin', '/api/config',
        '/rest', '/rest/api', '/ws', '/websocket',
        '/redoc', '/docs', '/documentation'
      ],

      // Debug & server info
      debug: [
        '/phpinfo.php', '/info.php', '/test.php', '/debug', '/debug/',
        '/server-status', '/server-info', '/_debug', '/__debug__',
        '/trace', '/trace.axd', '/elmah.axd',
        '/console', '/_profiler', '/_wdt',
        '/actuator', '/actuator/health', '/actuator/env', '/actuator/beans',
        '/metrics', '/health', '/healthcheck', '/status',
        '/.well-known/security.txt', '/security.txt', '/humans.txt',
        '/crossdomain.xml', '/clientaccesspolicy.xml', '/sitemap.xml',
        '/robots.txt', '/favicon.ico'
      ],

      // Common directories
      directories: [
        '/images', '/img', '/css', '/js', '/static', '/assets',
        '/uploads', '/upload', '/files', '/media', '/documents',
        '/downloads', '/content', '/data', '/public', '/private',
        '/includes', '/include', '/inc', '/lib', '/libs',
        '/src', '/source', '/app', '/application',
        '/cgi-bin', '/scripts', '/bin', '/logs', '/log',
        '/temp', '/tmp', '/cache', '/test', '/tests',
        '/dev', '/staging', '/beta', '/demo',
        '/phpmyadmin', '/pma', '/adminer', '/adminer.php',
        '/mailman', '/mail', '/webmail', '/email'
      ]
    };

    this.axiosInstance = axios.create({
      timeout: this.timeout,
      maxRedirects: 0, // Don't follow redirects
      validateStatus: () => true,
      headers: { 'User-Agent': this.userAgent },
      httpsAgent: new https.Agent({ rejectUnauthorized: false })
    });
  }

  /**
   * Scan target for hidden paths
   */
  async scan(targetUrl, onProgress) {
    const findings = [];
    const discovered = [];

    try {
      const parsed = new URL(targetUrl.startsWith('http') ? targetUrl : `https://${targetUrl}`);
      const baseUrl = `${parsed.protocol}//${parsed.host}`;

      // Get a baseline 404 response for comparison
      const baseline404 = await this._get404Baseline(baseUrl);

      // Build full wordlist
      const allPaths = [
        ...this.wordlist.admin,
        ...this.wordlist.config,
        ...this.wordlist.vcs,
        ...this.wordlist.backups,
        ...this.wordlist.api,
        ...this.wordlist.debug,
        ...this.wordlist.directories
      ];

      if (onProgress) onProgress(`Scanning ${allPaths.length} paths on ${baseUrl}...`);

      // Process in batches for concurrency
      for (let i = 0; i < allPaths.length; i += this.concurrency) {
        const batch = allPaths.slice(i, i + this.concurrency);

        if (onProgress && i % 50 === 0) {
          onProgress(`Directory scan: ${i}/${allPaths.length} paths checked, ${discovered.length} found`);
        }

        const results = await Promise.allSettled(
          batch.map(path => this._checkPath(baseUrl, path, baseline404))
        );

        for (const result of results) {
          if (result.status === 'fulfilled' && result.value) {
            discovered.push(result.value);
          }
        }
      }

      // Categorize and create findings
      findings.push(...this._categorizeFindings(discovered, baseUrl));

      if (onProgress) onProgress(`Directory scan complete: ${discovered.length} paths accessible`);

    } catch (error) {
      if (onProgress) onProgress(`Directory scan error: ${error.message}`);
    }

    return { findings, discovered };
  }

  /** Check if a path exists */
  async _checkPath(baseUrl, path, baseline404) {
    try {
      const url = `${baseUrl}${path}`;
      const response = await this.axiosInstance.get(url);

      // Consider it found if:
      // - Status 200-299 (OK)
      // - Status 301/302 (redirect - something exists)
      // - Status 401/403 (forbidden - exists but protected)
      if (response.status >= 200 && response.status < 404) {
        const body = typeof response.data === 'string' ? response.data : '';

        // Filter false positives: skip if body matches 404 baseline
        if (baseline404 && body.length > 0 && Math.abs(body.length - baseline404.length) < 50) {
          return null; // Likely a custom 404 page
        }

        return {
          path,
          url,
          status: response.status,
          size: body.length,
          contentType: response.headers['content-type'] || '',
          redirect: response.headers['location'] || null,
          category: this._categorize(path)
        };
      }

      return null;
    } catch (e) {
      return null;
    }
  }

  /** Get baseline 404 response for false positive filtering */
  async _get404Baseline(baseUrl) {
    try {
      const response = await this.axiosInstance.get(`${baseUrl}/nonexistent-path-${Date.now()}-test`);
      return {
        status: response.status,
        length: (typeof response.data === 'string' ? response.data : '').length
      };
    } catch (e) {
      return null;
    }
  }

  /** Categorize a path */
  _categorize(path) {
    if (this.wordlist.admin.includes(path)) return 'admin';
    if (this.wordlist.config.includes(path)) return 'config';
    if (this.wordlist.vcs.includes(path)) return 'vcs';
    if (this.wordlist.backups.includes(path)) return 'backup';
    if (this.wordlist.api.includes(path)) return 'api';
    if (this.wordlist.debug.includes(path)) return 'debug';
    return 'directory';
  }

  /** Create security findings from discovered paths */
  _categorizeFindings(discovered, baseUrl) {
    const findings = [];

    // Critical: Config files, VCS, backups
    const criticalPaths = discovered.filter(d =>
      ['config', 'vcs', 'backup'].includes(d.category) && d.status === 200
    );

    for (const item of criticalPaths) {
      const severityMap = {
        config: { sev: 'critical', title: 'Exposed Configuration File' },
        vcs: { sev: 'critical', title: 'Exposed Version Control Data' },
        backup: { sev: 'high', title: 'Exposed Backup File' }
      };
      const info = severityMap[item.category] || { sev: 'high', title: 'Exposed Sensitive File' };

      findings.push({
        title: `${info.title}: ${item.path}`,
        severity: info.sev,
        category: 'Information Disclosure',
        cwe: item.category === 'vcs' ? 'CWE-538' : 'CWE-200',
        type: 'exposed_file',
        location: item.url,
        description: `Sensitive file accessible at ${item.path} (${item.status}, ${item.size} bytes). This may contain database credentials, API keys, source code, or internal configuration.`,
        impact: item.category === 'config'
          ? 'Configuration files may contain database passwords, API keys, secret tokens, and internal network information.'
          : item.category === 'vcs'
          ? 'Version control data can be used to download the entire source code of the application, revealing all vulnerabilities and secrets.'
          : 'Backup files may contain complete database dumps, source code, or historical data including credentials.',
        proof_of_concept: `GET ${item.url} → HTTP ${item.status} (${item.size} bytes)\nContent-Type: ${item.contentType}`,
        remediation: `Block access to ${item.path} in web server configuration. For Apache: use .htaccess deny rules. For Nginx: use location blocks with deny all.`,
        confidence: 'high',
        detected_by: ['dir-bruteforce']
      });
    }

    // High: Admin panels
    const adminPaths = discovered.filter(d => d.category === 'admin');
    if (adminPaths.length > 0) {
      const accessible = adminPaths.filter(p => p.status === 200);
      const protected_ = adminPaths.filter(p => [401, 403].includes(p.status));

      if (accessible.length > 0) {
        findings.push({
          title: `Admin Panel(s) Accessible Without Authentication`,
          severity: 'high',
          category: 'Broken Access Control',
          cwe: 'CWE-284',
          type: 'admin_exposed',
          location: accessible.map(p => p.url).join(', '),
          description: `Admin panels found at: ${accessible.map(p => `${p.path} (${p.status})`).join(', ')}. These are publicly accessible without additional authentication barriers.`,
          impact: 'Attackers can access admin functionality to modify site content, manage users, access sensitive data, or gain full control of the application.',
          proof_of_concept: accessible.map(p => `GET ${p.url} → HTTP ${p.status}`).join('\n'),
          remediation: 'Restrict admin access by IP, require VPN, add multi-factor authentication, or move to a non-standard path.',
          confidence: 'high',
          detected_by: ['dir-bruteforce']
        });
      }

      if (protected_.length > 0) {
        findings.push({
          title: `Admin Panels Detected (Protected)`,
          severity: 'medium',
          category: 'Information Disclosure',
          cwe: 'CWE-200',
          type: 'admin_found',
          location: protected_.map(p => p.url).join(', '),
          description: `Admin panels detected at: ${protected_.map(p => `${p.path} (${p.status})`).join(', ')}. They require authentication but their presence is confirmed.`,
          impact: 'Knowing the admin panel location allows targeted brute-force attacks.',
          proof_of_concept: protected_.map(p => `GET ${p.url} → HTTP ${p.status}`).join('\n'),
          remediation: 'Consider moving admin panels to non-standard paths and implementing rate limiting on login attempts.',
          confidence: 'high',
          detected_by: ['dir-bruteforce']
        });
      }
    }

    // Medium: API docs and debug endpoints
    const apiPaths = discovered.filter(d => d.category === 'api' && d.status === 200);
    if (apiPaths.length > 0) {
      findings.push({
        title: `API Documentation/Endpoints Exposed`,
        severity: 'medium',
        category: 'Information Disclosure',
        cwe: 'CWE-200',
        type: 'api_exposed',
        location: apiPaths.map(p => p.url).join(', '),
        description: `API endpoints/documentation found: ${apiPaths.map(p => p.path).join(', ')}. This reveals the API attack surface.`,
        impact: 'Attackers can use API documentation to understand all available endpoints and craft targeted attacks.',
        proof_of_concept: apiPaths.map(p => `GET ${p.url} → HTTP ${p.status}`).join('\n'),
        remediation: 'Restrict API documentation to authenticated users or internal networks only.',
        confidence: 'high',
        detected_by: ['dir-bruteforce']
      });
    }

    const debugPaths = discovered.filter(d => d.category === 'debug' && d.status === 200);
    if (debugPaths.length > 0) {
      findings.push({
        title: `Debug/Info Endpoints Exposed`,
        severity: 'high',
        category: 'Security Misconfiguration',
        cwe: 'CWE-489',
        type: 'debug_exposed',
        location: debugPaths.map(p => p.url).join(', '),
        description: `Debug/diagnostic endpoints found: ${debugPaths.map(p => p.path).join(', ')}. These may leak server configuration, environment variables, and internal state.`,
        impact: 'Debug endpoints often reveal sensitive server information including installed packages, environment variables, database configuration, and internal network details.',
        proof_of_concept: debugPaths.map(p => `GET ${p.url} → HTTP ${p.status} (${p.size} bytes)`).join('\n'),
        remediation: 'Disable all debug endpoints in production. Remove phpinfo.php, server-status, and actuator endpoints.',
        confidence: 'high',
        detected_by: ['dir-bruteforce']
      });
    }

    return findings;
  }
}

module.exports = DirBruteforcer;
