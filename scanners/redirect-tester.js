/**
 * Open Redirect Tester — Tests URL parameters for open redirect
 * vulnerabilities that can be used for phishing attacks.
 */

const axios = require('axios');
const https = require('https');
const { URL } = require('url');

class RedirectTester {
  constructor(options = {}) {
    this.timeout = options.timeout || 10000;
    this.userAgent = options.userAgent || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36';
    this.maxTests = options.maxTests || 200;
    this.testCount = 0;

    // Redirect parameter names commonly vulnerable
    this.redirectParams = [
      'url', 'redirect', 'redirect_url', 'redirect_uri', 'redir',
      'return', 'return_url', 'returnTo', 'return_to', 'returnUrl',
      'next', 'next_url', 'nextUrl', 'goto', 'go',
      'target', 'target_url', 'destination', 'dest',
      'continue', 'continueTo', 'forward', 'forward_url',
      'out', 'link', 'view', 'ref', 'referrer',
      'callback', 'callback_url', 'cb', 'checkout_url',
      'success', 'success_url', 'error_url', 'cancel_url',
      'login_url', 'logout_url', 'service', 'r', 'u'
    ];

    // Payloads to test for open redirect
    this.payloads = [
      { payload: 'https://evil.com', desc: 'Direct external URL' },
      { payload: '//evil.com', desc: 'Protocol-relative URL' },
      { payload: '/\\evil.com', desc: 'Backslash bypass' },
      { payload: '///evil.com', desc: 'Triple slash' },
      { payload: 'https://evil.com%23.target.com', desc: 'Fragment bypass' },
      { payload: 'https://evil.com%2f.target.com', desc: 'Encoded slash bypass' },
      { payload: 'https://target.com@evil.com', desc: 'Userinfo bypass' },
      { payload: 'https://evil.com#@target.com', desc: 'Fragment + userinfo' },
      { payload: 'javascript:alert(1)', desc: 'JavaScript protocol' },
      { payload: 'data:text/html,<script>alert(1)</script>', desc: 'Data URI' },
      { payload: '%0d%0aLocation:%20https://evil.com', desc: 'CRLF injection' },
    ];

    this.axiosInstance = axios.create({
      timeout: this.timeout,
      maxRedirects: 0, // Don't follow redirects — we want to see them
      validateStatus: () => true,
      headers: { 'User-Agent': this.userAgent },
      httpsAgent: new https.Agent({ rejectUnauthorized: false })
    });
  }

  /**
   * Test for open redirect vulnerabilities
   */
  async test(crawlResults, targetUrl, onProgress) {
    const findings = [];
    this.testCount = 0;

    const parsed = new URL(targetUrl.startsWith('http') ? targetUrl : `https://${targetUrl}`);
    const baseUrl = `${parsed.protocol}//${parsed.host}`;

    // Collect all pages to test
    const pages = (crawlResults.pages || []).map(p => p.url).slice(0, 20);
    const discoveredParams = crawlResults.parameters || [];

    // Find redirect-like parameters in the crawl results
    const targetParams = this.redirectParams.filter(p =>
      discoveredParams.includes(p) ||
      pages.some(page => page.includes(`${p}=`))
    );

    // Also always test common redirect params on key pages
    const allTestParams = [...new Set([...targetParams, ...this.redirectParams.slice(0, 15)])];

    if (onProgress) onProgress(`Testing ${allTestParams.length} redirect parameters on ${Math.min(pages.length, 10)} pages...`);

    // Test each page + param + payload combination
    for (const page of pages.slice(0, 10)) {
      if (this.testCount >= this.maxTests) break;

      for (const param of allTestParams) {
        if (this.testCount >= this.maxTests) break;

        for (const xPayload of this.payloads.slice(0, 5)) {
          if (this.testCount >= this.maxTests) break;
          this.testCount++;

          try {
            const testUrl = new URL(page);
            testUrl.searchParams.set(param, xPayload.payload);

            const response = await this.axiosInstance.get(testUrl.toString());

            // Check for redirect
            const location = response.headers['location'] || '';
            const isRedirect = [301, 302, 303, 307, 308].includes(response.status);

            if (isRedirect && this._isExternalRedirect(location, parsed.hostname)) {
              findings.push({
                title: `Open Redirect via "${param}" Parameter`,
                severity: 'medium',
                category: 'Open Redirect (CWE-601)',
                cwe: 'CWE-601',
                type: 'open_redirect',
                location: testUrl.toString(),
                description: `Open redirect detected. Setting the "${param}" parameter to "${xPayload.payload}" (${xPayload.desc}) causes the server to redirect to an external URL.\n\nRedirect: ${response.status} → ${location}`,
                impact: 'Attackers can craft phishing links that appear to come from the legitimate domain but redirect victims to malicious sites. This can be combined with OAuth flows for token theft.',
                proof_of_concept: `GET ${testUrl.toString()}\n\nHTTP/${response.status}\nLocation: ${location}\n\nThe server redirects to an attacker-controlled URL.`,
                remediation: `Validate redirect URLs against a whitelist of allowed domains. Use relative paths instead of full URLs for redirects. Never accept user-supplied URLs for redirects without validation.`,
                confidence: 'high',
                detected_by: ['redirect-tester']
              });
              break; // Found redirect for this param
            }

            // Also check for meta refresh or JavaScript redirects in body
            if (response.status === 200) {
              const body = typeof response.data === 'string' ? response.data : '';
              if (body.includes(xPayload.payload) &&
                  (body.includes('http-equiv="refresh"') || body.includes('window.location') || body.includes('document.location'))) {
                findings.push({
                  title: `Client-Side Open Redirect via "${param}" Parameter`,
                  severity: 'medium',
                  category: 'Open Redirect (CWE-601)',
                  cwe: 'CWE-601',
                  type: 'open_redirect_client',
                  location: testUrl.toString(),
                  description: `Client-side redirect detected. The "${param}" parameter value is reflected in a JavaScript redirect or meta refresh tag: ${xPayload.desc}.`,
                  impact: 'Similar to server-side redirects, attackers can create phishing links that redirect from the trusted domain to a malicious site.',
                  proof_of_concept: `GET ${testUrl.toString()}\n\nPayload "${xPayload.payload}" was reflected in a redirect context in the response body.`,
                  remediation: 'Validate and sanitize all redirect URLs. Use a whitelist approach.',
                  confidence: 'medium',
                  detected_by: ['redirect-tester']
                });
                break;
              }
            }
          } catch (e) { /* skip */ }
        }
      }
    }

    if (onProgress) onProgress(`Redirect testing complete: ${findings.length} open redirects found`);

    return findings;
  }

  /** Check if a redirect goes to an external domain */
  _isExternalRedirect(location, originalHost) {
    if (!location) return false;
    try {
      // Handle protocol-relative URLs
      const url = location.startsWith('//') ? `https:${location}` : location;
      const parsed = new URL(url);
      return parsed.hostname !== originalHost &&
             !parsed.hostname.endsWith(`.${originalHost}`);
    } catch (e) {
      // If it starts with a non-relative path, it might be an external URL
      return location.startsWith('http') || location.startsWith('//');
    }
  }
}

module.exports = RedirectTester;
