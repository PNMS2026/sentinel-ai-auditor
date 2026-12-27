/**
 * Subdomain Enumerator — Discovers subdomains via DNS brute-forcing
 * and certificate transparency logs.
 */

const dns = require('dns');
const https = require('https');
const axios = require('axios');
const { URL } = require('url');

class SubdomainEnumerator {
  constructor(options = {}) {
    this.timeout = options.timeout || 5000;
    this.concurrency = options.concurrency || 20;
    this.resolver = new dns.Resolver();
    this.resolver.setServers(['8.8.8.8', '1.1.1.1', '8.8.4.4']);

    // Common subdomain prefixes
    this.wordlist = [
      // High-priority
      'www', 'mail', 'ftp', 'admin', 'api', 'app', 'dev', 'staging',
      'test', 'beta', 'demo', 'login', 'portal', 'secure', 'vpn',
      'remote', 'webmail', 'smtp', 'pop', 'imap', 'ns1', 'ns2',
      'dns', 'mx', 'cdn', 'static', 'assets', 'media', 'img',
      'images', 'docs', 'help', 'support', 'wiki', 'blog',
      'shop', 'store', 'pay', 'payment', 'billing', 'checkout',

      // Infrastructure
      'db', 'database', 'mysql', 'postgres', 'redis', 'mongo',
      'elastic', 'kibana', 'grafana', 'prometheus', 'jenkins',
      'ci', 'cd', 'build', 'deploy', 'git', 'gitlab', 'bitbucket',
      'docker', 'k8s', 'kubernetes', 'registry', 'vault',
      'proxy', 'lb', 'loadbalancer', 'gateway', 'edge',
      'monitoring', 'nagios', 'zabbix', 'status', 'health',

      // Services
      'auth', 'oauth', 'sso', 'id', 'identity', 'account', 'accounts',
      'user', 'users', 'member', 'members', 'client', 'clients',
      'dashboard', 'panel', 'console', 'manage', 'management',
      'internal', 'intranet', 'extranet', 'corp', 'corporate',
      'crm', 'erp', 'hr', 'jira', 'slack', 'teams',

      // Regional/versioned
      'us', 'eu', 'uk', 'de', 'fr', 'jp', 'cn', 'au', 'in',
      'v1', 'v2', 'v3', 'api-v1', 'api-v2',
      'old', 'new', 'legacy', 'next', 'preview',
      'sandbox', 'uat', 'qa', 'preprod', 'pre-prod',

      // Common patterns
      'm', 'mobile', 'wap', 'touch',
      'web', 'web1', 'web2', 'server', 'server1', 'server2',
      'node', 'node1', 'node2', 'worker', 'worker1',
      'cache', 'cache1', 'backup', 'bak', 'archive',
      'search', 'feed', 'rss', 'xml', 'json',
      'ws', 'websocket', 'socket', 'realtime', 'stream',
      'upload', 'download', 'file', 'files', 'storage',
      's3', 'bucket', 'blob', 'cloud',
    ];
  }

  /**
   * Enumerate subdomains for a domain
   */
  async enumerate(targetUrl, onProgress) {
    const findings = [];
    const discovered = [];

    try {
      // Extract base domain
      const parsed = new URL(targetUrl.startsWith('http') ? targetUrl : `https://${targetUrl}`);
      const domain = parsed.hostname;

      // Remove www. if present
      const baseDomain = domain.replace(/^www\./, '');

      if (onProgress) onProgress(`Enumerating subdomains for ${baseDomain}...`);

      // Method 1: Certificate Transparency logs
      if (onProgress) onProgress('Checking Certificate Transparency logs...');
      const ctSubdomains = await this._checkCertTransparency(baseDomain);
      for (const sub of ctSubdomains) {
        if (!discovered.find(d => d.subdomain === sub)) {
          discovered.push({ subdomain: sub, source: 'cert-transparency' });
        }
      }
      if (onProgress) onProgress(`CT logs: found ${ctSubdomains.length} subdomains`);

      // Method 2: DNS brute-force
      if (onProgress) onProgress(`DNS brute-forcing ${this.wordlist.length} prefixes...`);

      for (let i = 0; i < this.wordlist.length; i += this.concurrency) {
        const batch = this.wordlist.slice(i, i + this.concurrency);

        if (onProgress && i % 50 === 0) {
          onProgress(`DNS scan: ${i}/${this.wordlist.length} prefixes, ${discovered.length} found`);
        }

        const results = await Promise.allSettled(
          batch.map(prefix => this._resolveSubdomain(`${prefix}.${baseDomain}`))
        );

        for (let j = 0; j < results.length; j++) {
          if (results[j].status === 'fulfilled' && results[j].value) {
            const sub = `${batch[j]}.${baseDomain}`;
            if (!discovered.find(d => d.subdomain === sub)) {
              discovered.push({
                subdomain: sub,
                ip: results[j].value,
                source: 'dns-bruteforce'
              });
            }
          }
        }
      }

      if (onProgress) onProgress(`Checking ${discovered.length} subdomains for HTTP services...`);

      // Check which subdomains have HTTP services
      for (let i = 0; i < discovered.length; i += this.concurrency) {
        const batch = discovered.slice(i, i + this.concurrency);
        const results = await Promise.allSettled(
          batch.map(d => this._checkHTTP(d.subdomain))
        );

        for (let j = 0; j < results.length; j++) {
          if (results[j].status === 'fulfilled' && results[j].value) {
            batch[j].http = results[j].value;
          }
        }
      }

      // Create findings
      if (discovered.length > 0) {
        const withHttp = discovered.filter(d => d.http);
        const withoutHttp = discovered.filter(d => !d.http);

        findings.push({
          title: `${discovered.length} Subdomains Discovered`,
          severity: 'info',
          category: 'Reconnaissance',
          cwe: 'CWE-200',
          type: 'subdomain_enum',
          location: baseDomain,
          description: `Found ${discovered.length} subdomains for ${baseDomain}:\n\n` +
            `HTTP services (${withHttp.length}):\n` +
            withHttp.map(d => `  • ${d.subdomain} → ${d.http.url} (${d.http.status}) ${d.http.title || ''}`).join('\n') +
            (withoutHttp.length > 0 ? `\n\nDNS only (${withoutHttp.length}):\n` +
            withoutHttp.map(d => `  • ${d.subdomain} (${d.ip || 'resolved'})`).join('\n') : ''),
          impact: 'Subdomains expand the attack surface. Development, staging, and internal subdomains often have weaker security controls.',
          proof_of_concept: `Subdomains discovered via: DNS brute-force + Certificate Transparency logs.\n\n${discovered.map(d => `${d.subdomain} [${d.source}] ${d.ip ? `→ ${d.ip}` : ''} ${d.http ? `→ ${d.http.url} (${d.http.status})` : ''}`).join('\n')}`,
          remediation: 'Review all subdomains for sensitive services. Ensure staging/dev environments are not publicly accessible. Remove unused DNS records.',
          confidence: 'high',
          detected_by: ['subdomain-enum']
        });

        // Flag risky subdomains
        const riskyPrefixes = ['admin', 'staging', 'dev', 'test', 'internal', 'vpn', 'jenkins', 'git', 'phpmyadmin', 'db', 'database', 'grafana', 'kibana', 'debug', 'backup', 'sandbox'];
        const risky = discovered.filter(d =>
          riskyPrefixes.some(p => d.subdomain.startsWith(`${p}.`)) && d.http
        );

        if (risky.length > 0) {
          findings.push({
            title: `${risky.length} Potentially Sensitive Subdomains Accessible`,
            severity: 'high',
            category: 'Attack Surface',
            cwe: 'CWE-200',
            type: 'sensitive_subdomain',
            location: risky.map(d => d.subdomain).join(', '),
            description: `Found sensitive subdomains with HTTP services:\n${risky.map(d => `• ${d.subdomain} → ${d.http.url} (${d.http.status})`).join('\n')}\n\nThese may expose admin panels, development environments, or internal tools.`,
            impact: 'Staging and development environments often have weaker security, default credentials, or debug modes enabled.',
            proof_of_concept: risky.map(d => `${d.subdomain}: ${d.http.url} → HTTP ${d.http.status}`).join('\n'),
            remediation: 'Restrict access to sensitive subdomains via IP whitelist, VPN, or remove public DNS records. Ensure dev/staging environments have the same security controls as production.',
            confidence: 'high',
            detected_by: ['subdomain-enum']
          });
        }
      }

      if (onProgress) onProgress(`Subdomain enumeration complete: ${discovered.length} found`);

    } catch (error) {
      if (onProgress) onProgress(`Subdomain enum error: ${error.message}`);
    }

    return { findings, discovered };
  }

  /** Resolve a subdomain via DNS */
  async _resolveSubdomain(subdomain) {
    return new Promise((resolve) => {
      this.resolver.resolve4(subdomain, { ttl: false }, (err, addresses) => {
        if (err) { resolve(null); return; }
        resolve(addresses[0] || null);
      });
      // Timeout
      setTimeout(() => resolve(null), 3000);
    });
  }

  /** Check Certificate Transparency logs */
  async _checkCertTransparency(domain) {
    const subdomains = new Set();
    try {
      const response = await axios.get(`https://crt.sh/?q=%.${domain}&output=json`, {
        timeout: 15000,
        validateStatus: () => true
      });

      if (response.status === 200 && Array.isArray(response.data)) {
        for (const entry of response.data) {
          const name = entry.name_value || '';
          name.split('\n').forEach(n => {
            n = n.trim().toLowerCase();
            if (n.endsWith(`.${domain}`) && !n.includes('*')) {
              subdomains.add(n);
            }
          });
        }
      }
    } catch (e) {
      // CT log check failed — continue with DNS
    }
    return [...subdomains];
  }

  /** Check if a subdomain has an HTTP service */
  async _checkHTTP(subdomain) {
    for (const protocol of ['https', 'http']) {
      try {
        const url = `${protocol}://${subdomain}`;
        const response = await axios.get(url, {
          timeout: 5000,
          maxRedirects: 3,
          validateStatus: () => true,
          headers: { 'User-Agent': 'Mozilla/5.0' },
          httpsAgent: new https.Agent({ rejectUnauthorized: false })
        });

        // Extract page title
        let title = '';
        const titleMatch = (typeof response.data === 'string' ? response.data : '').match(/<title[^>]*>(.*?)<\/title>/i);
        if (titleMatch) title = titleMatch[1].trim().substring(0, 100);

        return {
          url,
          status: response.status,
          title,
          server: response.headers['server'] || ''
        };
      } catch (e) {
        continue;
      }
    }
    return null;
  }
}

module.exports = SubdomainEnumerator;
