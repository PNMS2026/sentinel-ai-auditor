/**
 * Web Scanner — Performs comprehensive website security analysis.
 * Checks HTTP headers, SSL, cookies, forms, technology stack,
 * and feeds results to AI models for deep analysis.
 */

const axios = require('axios');
const cheerio = require('cheerio');
const https = require('https');
const url = require('url');
const config = require('../config');

class WebScanner {
  constructor() {
    this.timeout = config.scanner.timeout;
    this.userAgent = config.scanner.userAgent;
    this.requiredHeaders = config.scanner.securityHeaders;
  }

  /**
   * Perform a full website security scan
   */
  async scan(targetUrl, onProgress) {
    const results = {
      target: targetUrl,
      timestamp: new Date().toISOString(),
      checks: {},
      findings: [],
      technology: {},
      pages_analyzed: 0
    };

    try {
      // Normalize URL
      if (!targetUrl.startsWith('http')) {
        targetUrl = 'https://' + targetUrl;
      }

      if (onProgress) onProgress('Fetching target page...');
      const response = await this._fetchPage(targetUrl);

      if (onProgress) onProgress('Analyzing HTTP security headers...');
      results.checks.headers = this._analyzeHeaders(response.headers, targetUrl);
      results.findings.push(...results.checks.headers.findings);

      if (onProgress) onProgress('Checking SSL/TLS configuration...');
      results.checks.ssl = await this._checkSSL(targetUrl);
      results.findings.push(...results.checks.ssl.findings);

      if (onProgress) onProgress('Analyzing cookies...');
      results.checks.cookies = this._analyzeCookies(response.headers);
      results.findings.push(...results.checks.cookies.findings);

      if (onProgress) onProgress('Detecting technology stack...');
      results.technology = this._detectTechnology(response.data, response.headers);

      if (onProgress) onProgress('Analyzing page content and forms...');
      results.checks.content = this._analyzeContent(response.data, targetUrl);
      results.findings.push(...results.checks.content.findings);

      if (onProgress) onProgress('Checking CORS configuration...');
      results.checks.cors = await this._checkCORS(targetUrl);
      results.findings.push(...results.checks.cors.findings);

      if (onProgress) onProgress('Testing for information disclosure...');
      results.checks.disclosure = await this._checkInfoDisclosure(targetUrl);
      results.findings.push(...results.checks.disclosure.findings);

      if (onProgress) onProgress('Checking common sensitive paths...');
      results.checks.paths = await this._checkSensitivePaths(targetUrl);
      results.findings.push(...results.checks.paths.findings);

      results.pages_analyzed = 1;

      // Sort findings by severity
      const severityOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
      results.findings.sort((a, b) =>
        (severityOrder[a.severity] || 5) - (severityOrder[b.severity] || 5)
      );

    } catch (error) {
      results.error = `Failed to scan target: ${error.message}`;
      results.findings.push({
        title: 'Scan Error',
        severity: 'info',
        category: 'Scanner',
        description: `Could not complete scan: ${error.message}`,
        remediation: 'Verify the URL is accessible and try again.'
      });
    }

    return results;
  }

  /** Fetch a page with proper error handling */
  async _fetchPage(targetUrl) {
    return axios.get(targetUrl, {
      timeout: this.timeout,
      maxRedirects: 5,
      validateStatus: () => true, // Accept all status codes
      headers: {
        'User-Agent': this.userAgent,
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
      },
      httpsAgent: new https.Agent({ rejectUnauthorized: false })
    });
  }

  /** Analyze HTTP security headers */
  _analyzeHeaders(headers, targetUrl) {
    const findings = [];
    const headerStatus = {};

    const headerChecks = {
      'content-security-policy': {
        severity: 'high',
        title: 'Missing Content-Security-Policy Header',
        description: 'No CSP header found. This allows attackers to inject malicious scripts (XSS) and load unauthorized resources.',
        remediation: "Add a Content-Security-Policy header. Start with: Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'"
      },
      'x-content-type-options': {
        severity: 'medium',
        title: 'Missing X-Content-Type-Options Header',
        description: 'Without nosniff, browsers may MIME-sniff content, potentially executing uploaded files as scripts.',
        remediation: 'Add header: X-Content-Type-Options: nosniff'
      },
      'x-frame-options': {
        severity: 'medium',
        title: 'Missing X-Frame-Options Header',
        description: 'The site can be embedded in iframes, making it vulnerable to clickjacking attacks.',
        remediation: 'Add header: X-Frame-Options: DENY (or SAMEORIGIN if iframing is needed)'
      },
      'strict-transport-security': {
        severity: 'high',
        title: 'Missing HSTS Header',
        description: 'Without HSTS, the site is vulnerable to SSL stripping and protocol downgrade attacks.',
        remediation: 'Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload'
      },
      'referrer-policy': {
        severity: 'low',
        title: 'Missing Referrer-Policy Header',
        description: 'Without a referrer policy, the full URL (including query parameters with sensitive data) may leak to third parties.',
        remediation: 'Add header: Referrer-Policy: strict-origin-when-cross-origin'
      },
      'permissions-policy': {
        severity: 'low',
        title: 'Missing Permissions-Policy Header',
        description: 'Without a permissions policy, third-party scripts could access browser features (camera, microphone, geolocation).',
        remediation: "Add header: Permissions-Policy: camera=(), microphone=(), geolocation=()"
      },
      'cross-origin-opener-policy': {
        severity: 'low',
        title: 'Missing Cross-Origin-Opener-Policy',
        description: 'Without COOP, the page might be vulnerable to cross-origin attacks via window references.',
        remediation: 'Add header: Cross-Origin-Opener-Policy: same-origin'
      }
    };

    for (const [header, check] of Object.entries(headerChecks)) {
      const value = headers[header];
      headerStatus[header] = { present: !!value, value: value || null };

      if (!value) {
        findings.push({
          title: check.title,
          severity: check.severity,
          category: 'Security Headers',
          description: check.description,
          remediation: check.remediation
        });
      }
    }

    // Check for server version disclosure
    const server = headers['server'];
    if (server && /[\d.]+/.test(server)) {
      findings.push({
        title: 'Server Version Disclosure',
        severity: 'low',
        category: 'Information Disclosure',
        description: `Server header reveals version information: "${server}". This helps attackers identify known vulnerabilities for this version.`,
        remediation: 'Remove or sanitize the Server header to hide version information.'
      });
    }

    // Check for X-Powered-By
    const poweredBy = headers['x-powered-by'];
    if (poweredBy) {
      findings.push({
        title: 'X-Powered-By Header Exposed',
        severity: 'low',
        category: 'Information Disclosure',
        description: `X-Powered-By header reveals technology: "${poweredBy}".`,
        remediation: 'Remove the X-Powered-By header from server responses.'
      });
    }

    return { headers: headerStatus, findings };
  }

  /** Check SSL/TLS configuration */
  async _checkSSL(targetUrl) {
    const findings = [];
    const sslInfo = {};

    try {
      const parsed = new URL(targetUrl);
      if (parsed.protocol !== 'https:') {
        findings.push({
          title: 'Site Not Using HTTPS',
          severity: 'critical',
          category: 'Transport Security',
          description: 'The site is served over plain HTTP. All traffic, including credentials and session tokens, is transmitted in cleartext.',
          remediation: 'Enable HTTPS with a valid TLS certificate. Use services like Let\'s Encrypt for free certificates.'
        });
        return { ssl: sslInfo, findings };
      }

      // Check certificate details
      const certInfo = await new Promise((resolve, reject) => {
        const req = https.request(
          { hostname: parsed.hostname, port: 443, method: 'HEAD', rejectUnauthorized: false },
          (res) => {
            const cert = res.socket.getPeerCertificate();
            resolve(cert);
          }
        );
        req.on('error', reject);
        req.setTimeout(10000, () => { req.destroy(); reject(new Error('timeout')); });
        req.end();
      });

      if (certInfo && certInfo.valid_to) {
        sslInfo.issuer = certInfo.issuer?.O || 'Unknown';
        sslInfo.validTo = certInfo.valid_to;
        sslInfo.subject = certInfo.subject?.CN || 'Unknown';

        // Check expiry
        const expiryDate = new Date(certInfo.valid_to);
        const daysUntilExpiry = (expiryDate - new Date()) / (1000 * 60 * 60 * 24);

        if (daysUntilExpiry < 0) {
          findings.push({
            title: 'SSL Certificate Expired',
            severity: 'critical',
            category: 'Transport Security',
            description: `The SSL certificate expired on ${certInfo.valid_to}.`,
            remediation: 'Renew the SSL certificate immediately.'
          });
        } else if (daysUntilExpiry < 30) {
          findings.push({
            title: 'SSL Certificate Expiring Soon',
            severity: 'medium',
            category: 'Transport Security',
            description: `SSL certificate expires in ${Math.floor(daysUntilExpiry)} days (${certInfo.valid_to}).`,
            remediation: 'Renew the SSL certificate before expiry.'
          });
        }

        sslInfo.daysUntilExpiry = Math.floor(daysUntilExpiry);
      }
    } catch (error) {
      sslInfo.error = error.message;
    }

    return { ssl: sslInfo, findings };
  }

  /** Analyze cookies for security flags */
  _analyzeCookies(headers) {
    const findings = [];
    const cookieData = [];

    const setCookies = headers['set-cookie'];
    if (!setCookies) return { cookies: [], findings };

    const cookies = Array.isArray(setCookies) ? setCookies : [setCookies];

    for (const cookie of cookies) {
      const parts = cookie.split(';').map(p => p.trim());
      const nameValue = parts[0];
      const name = nameValue.split('=')[0];
      const flags = parts.slice(1).map(f => f.toLowerCase());

      const info = {
        name,
        httpOnly: flags.some(f => f === 'httponly'),
        secure: flags.some(f => f === 'secure'),
        sameSite: flags.find(f => f.startsWith('samesite'))?.split('=')[1] || 'not set'
      };
      cookieData.push(info);

      // Check for session-like cookies missing security flags
      const isSessionLike = /sess|token|auth|login|jwt|sid/i.test(name);

      if (!info.httpOnly && isSessionLike) {
        findings.push({
          title: `Cookie "${name}" Missing HttpOnly Flag`,
          severity: 'high',
          category: 'Cookie Security',
          description: `Session cookie "${name}" is accessible via JavaScript, making it vulnerable to XSS-based session hijacking.`,
          remediation: `Set the HttpOnly flag on the "${name}" cookie.`
        });
      }

      if (!info.secure) {
        findings.push({
          title: `Cookie "${name}" Missing Secure Flag`,
          severity: 'medium',
          category: 'Cookie Security',
          description: `Cookie "${name}" can be transmitted over unencrypted HTTP connections.`,
          remediation: `Set the Secure flag on the "${name}" cookie.`
        });
      }

      if (info.sameSite === 'not set' || info.sameSite === 'none') {
        findings.push({
          title: `Cookie "${name}" Weak SameSite Policy`,
          severity: 'medium',
          category: 'Cookie Security',
          description: `Cookie "${name}" has no or weak SameSite restriction, potentially enabling CSRF attacks.`,
          remediation: `Set SameSite=Lax or SameSite=Strict on the "${name}" cookie.`
        });
      }
    }

    return { cookies: cookieData, findings };
  }

  /** Detect technology stack */
  _detectTechnology(html, headers) {
    const tech = { frameworks: [], server: [], libraries: [], cms: [] };

    // Server-side detection
    if (headers['server']) tech.server.push(headers['server']);
    if (headers['x-powered-by']) tech.server.push(headers['x-powered-by']);

    // Frontend framework detection
    if (/react/i.test(html) || /data-reactroot/i.test(html)) tech.frameworks.push('React');
    if (/ng-app|angular/i.test(html)) tech.frameworks.push('Angular');
    if (/vue\.js|v-bind|v-if/i.test(html)) tech.frameworks.push('Vue.js');
    if (/__next|next\.js/i.test(html)) tech.frameworks.push('Next.js');
    if (/__nuxt|nuxt/i.test(html)) tech.frameworks.push('Nuxt.js');
    if (/svelte/i.test(html)) tech.frameworks.push('Svelte');

    // Library detection
    if (/jquery/i.test(html)) tech.libraries.push('jQuery');
    if (/bootstrap/i.test(html)) tech.libraries.push('Bootstrap');
    if (/tailwind/i.test(html)) tech.libraries.push('Tailwind CSS');
    if (/lodash/i.test(html)) tech.libraries.push('Lodash');

    // CMS detection
    if (/wp-content|wordpress/i.test(html)) tech.cms.push('WordPress');
    if (/drupal/i.test(html)) tech.cms.push('Drupal');
    if (/joomla/i.test(html)) tech.cms.push('Joomla');
    if (/shopify/i.test(html)) tech.cms.push('Shopify');
    if (/wix\.com/i.test(html)) tech.cms.push('Wix');
    if (/squarespace/i.test(html)) tech.cms.push('Squarespace');

    return tech;
  }

  /** Analyze page content for security issues */
  _analyzeContent(html, targetUrl) {
    const findings = [];
    const $ = cheerio.load(html);

    // Check forms for CSRF tokens
    const forms = $('form');
    forms.each((i, form) => {
      const action = $(form).attr('action') || '';
      const method = ($(form).attr('method') || 'get').toLowerCase();
      const hasCSRFToken = $(form).find('input[name*="csrf"], input[name*="token"], input[name*="_token"], input[name*="authenticity"]').length > 0;

      if (method === 'post' && !hasCSRFToken) {
        findings.push({
          title: `Form Missing CSRF Token`,
          severity: 'high',
          category: 'CSRF',
          description: `A POST form (action: "${action || 'self'}") does not contain a CSRF token, making it vulnerable to cross-site request forgery.`,
          remediation: 'Add a CSRF token to all POST forms. Most frameworks provide built-in CSRF protection.'
        });
      }

      // Check for password fields without autocomplete=off
      const passwordFields = $(form).find('input[type="password"]');
      if (passwordFields.length > 0) {
        const hasAutocomplete = $(form).attr('autocomplete') === 'off' ||
          passwordFields.filter('[autocomplete="off"], [autocomplete="new-password"]').length > 0;
        if (!hasAutocomplete) {
          findings.push({
            title: 'Password Field Without Autocomplete Control',
            severity: 'low',
            category: 'Authentication',
            description: 'Password fields allow browser autocomplete, which could expose credentials on shared devices.',
            remediation: 'Add autocomplete="new-password" to password input fields.'
          });
        }
      }
    });

    // Check for mixed content
    const httpResources = [];
    $('script[src], link[href], img[src], iframe[src]').each((i, el) => {
      const src = $(el).attr('src') || $(el).attr('href') || '';
      if (src.startsWith('http://')) {
        httpResources.push(src);
      }
    });
    if (httpResources.length > 0 && targetUrl.startsWith('https://')) {
      findings.push({
        title: 'Mixed Content Detected',
        severity: 'medium',
        category: 'Transport Security',
        description: `${httpResources.length} resource(s) loaded over HTTP on an HTTPS page: ${httpResources.slice(0, 3).join(', ')}`,
        remediation: 'Load all resources over HTTPS to prevent mixed content vulnerabilities.'
      });
    }

    // Check for inline scripts (potential XSS vectors)
    const inlineScripts = $('script:not([src])');
    if (inlineScripts.length > 5) {
      findings.push({
        title: 'Excessive Inline JavaScript',
        severity: 'info',
        category: 'Code Quality',
        description: `Found ${inlineScripts.length} inline script blocks. Inline scripts complicate CSP deployment and increase XSS risk.`,
        remediation: 'Move inline scripts to external files and implement a strict CSP.'
      });
    }

    // Check for sensitive information in HTML comments
    const htmlContent = $.html();
    const commentMatches = htmlContent.match(/<!--[\s\S]*?-->/g) || [];
    const sensitiveComments = commentMatches.filter(c =>
      /password|secret|api[_-]?key|token|todo|fixme|hack|bug|vulnerable/i.test(c)
    );
    if (sensitiveComments.length > 0) {
      findings.push({
        title: 'Sensitive Information in HTML Comments',
        severity: 'medium',
        category: 'Information Disclosure',
        description: `Found ${sensitiveComments.length} HTML comments containing potentially sensitive keywords (passwords, API keys, TODOs, etc.).`,
        remediation: 'Remove all comments containing sensitive information from production HTML.'
      });
    }

    // Check for external script loading from unusual domains
    const externalScripts = [];
    $('script[src]').each((i, el) => {
      const src = $(el).attr('src');
      if (src && !src.startsWith('/') && !src.startsWith('./')) {
        externalScripts.push(src);
      }
    });

    return { forms: forms.length, externalScripts, findings };
  }

  /** Check CORS configuration */
  async _checkCORS(targetUrl) {
    const findings = [];

    try {
      const response = await axios.options(targetUrl, {
        headers: {
          'Origin': 'https://evil-attacker.com',
          'Access-Control-Request-Method': 'GET',
          'User-Agent': this.userAgent
        },
        timeout: this.timeout,
        validateStatus: () => true,
        httpsAgent: new https.Agent({ rejectUnauthorized: false })
      });

      const acao = response.headers['access-control-allow-origin'];
      const acac = response.headers['access-control-allow-credentials'];

      if (acao === '*') {
        findings.push({
          title: 'Wildcard CORS Policy',
          severity: 'medium',
          category: 'CORS Misconfiguration',
          description: 'The server allows any origin to access resources via CORS (Access-Control-Allow-Origin: *). This could expose sensitive data to malicious websites.',
          remediation: 'Restrict CORS to specific trusted domains instead of using a wildcard.'
        });
      }

      if (acao === 'https://evil-attacker.com') {
        findings.push({
          title: 'CORS Origin Reflection Vulnerability',
          severity: 'high',
          category: 'CORS Misconfiguration',
          description: 'The server reflects any Origin header in Access-Control-Allow-Origin. An attacker can read sensitive data from the site via a malicious page.',
          remediation: 'Validate the Origin header against a whitelist of trusted domains.'
        });
      }

      if (acac === 'true' && (acao === '*' || acao === 'https://evil-attacker.com')) {
        findings.push({
          title: 'CORS Credentials with Wildcard/Reflected Origin',
          severity: 'critical',
          category: 'CORS Misconfiguration',
          description: 'The server allows credentials (cookies) with a permissive CORS policy. An attacker can make authenticated requests and read responses from a victim\'s browser.',
          remediation: 'Never combine Access-Control-Allow-Credentials: true with a wildcard or reflected origin.'
        });
      }
    } catch (e) {
      // CORS check failed — not necessarily a problem
    }

    return { findings };
  }

  /** Check for information disclosure via common endpoints */
  async _checkInfoDisclosure(targetUrl) {
    const findings = [];
    const parsed = new URL(targetUrl);
    const baseUrl = `${parsed.protocol}//${parsed.host}`;

    // Check for common info disclosure endpoints
    const checks = [
      { path: '/robots.txt', name: 'robots.txt', check: (data) => /disallow/i.test(data) },
      { path: '/.env', name: '.env file', severity: 'critical', check: (data) => /=/.test(data) && data.length < 10000 },
      { path: '/.git/HEAD', name: 'Git repository', severity: 'critical', check: (data) => /ref:/.test(data) },
      { path: '/wp-config.php.bak', name: 'WordPress config backup', severity: 'critical', check: (data) => /DB_PASSWORD/i.test(data) },
      { path: '/server-status', name: 'Apache server-status', severity: 'high', check: (data) => /Apache Server Status/i.test(data) },
      { path: '/phpinfo.php', name: 'PHP Info', severity: 'high', check: (data) => /phpinfo/i.test(data) },
    ];

    for (const check of checks) {
      try {
        const response = await axios.get(`${baseUrl}${check.path}`, {
          timeout: 5000,
          validateStatus: () => true,
          headers: { 'User-Agent': this.userAgent },
          httpsAgent: new https.Agent({ rejectUnauthorized: false }),
          maxContentLength: 50000
        });

        if (response.status === 200 && check.check(response.data)) {
          if (check.path === '/robots.txt') {
            // robots.txt is informational, not a vulnerability
            findings.push({
              title: 'Robots.txt Found',
              severity: 'info',
              category: 'Information Disclosure',
              description: `robots.txt found. May reveal hidden paths and directories.`,
              remediation: 'Review robots.txt to ensure it doesn\'t reveal sensitive paths.'
            });
          } else {
            findings.push({
              title: `${check.name} Exposed`,
              severity: check.severity || 'high',
              category: 'Information Disclosure',
              description: `Sensitive file accessible at ${check.path}. This can expose credentials, source code, or configuration data.`,
              remediation: `Block access to ${check.path} via server configuration.`
            });
          }
        }
      } catch (e) {
        // Endpoint not reachable — OK
      }
    }

    return { findings };
  }

  /** Check for common sensitive paths */
  async _checkSensitivePaths(targetUrl) {
    const findings = [];
    const parsed = new URL(targetUrl);
    const baseUrl = `${parsed.protocol}//${parsed.host}`;

    const paths = [
      '/admin', '/administrator', '/wp-admin', '/login', '/dashboard',
      '/api', '/api/v1', '/graphql', '/swagger', '/api-docs'
    ];

    const accessiblePaths = [];

    for (const path of paths) {
      try {
        const response = await axios.get(`${baseUrl}${path}`, {
          timeout: 5000,
          validateStatus: () => true,
          maxRedirects: 0,
          headers: { 'User-Agent': this.userAgent },
          httpsAgent: new https.Agent({ rejectUnauthorized: false })
        });

        if (response.status >= 200 && response.status < 400) {
          accessiblePaths.push({ path, status: response.status });
        }
      } catch (e) { /* ignore */ }
    }

    if (accessiblePaths.length > 0) {
      const adminPaths = accessiblePaths.filter(p =>
        /admin|dashboard|wp-admin/i.test(p.path)
      );
      const apiPaths = accessiblePaths.filter(p =>
        /api|graphql|swagger/i.test(p.path)
      );

      if (adminPaths.length > 0) {
        findings.push({
          title: 'Admin Panel Accessible',
          severity: 'medium',
          category: 'Access Control',
          description: `Admin-related paths are publicly accessible: ${adminPaths.map(p => p.path).join(', ')}`,
          remediation: 'Restrict admin panel access by IP, VPN, or additional authentication layers.'
        });
      }

      if (apiPaths.length > 0) {
        findings.push({
          title: 'API Endpoints/Documentation Exposed',
          severity: 'medium',
          category: 'Information Disclosure',
          description: `API-related paths are accessible: ${apiPaths.map(p => p.path).join(', ')}. This can reveal attack surface.`,
          remediation: 'Restrict API documentation to authenticated users or internal networks.'
        });
      }
    }

    return { paths: accessiblePaths, findings };
  }
}

module.exports = WebScanner;
