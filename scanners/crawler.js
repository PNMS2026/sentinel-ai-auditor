/**
 * Deep Web Crawler — Discovers all pages, forms, parameters, links,
 * and API endpoints on a target website for comprehensive attack surface mapping.
 */

const axios = require('axios');
const cheerio = require('cheerio');
const https = require('https');
const { URL } = require('url');

class Crawler {
  constructor(options = {}) {
    this.maxPages = options.maxPages || 100;
    this.maxDepth = options.maxDepth || 5;
    this.timeout = options.timeout || 10000;
    this.userAgent = options.userAgent || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';
    this.visited = new Set();
    this.queue = [];
    this.results = {
      pages: [],
      forms: [],
      parameters: new Set(),
      links: [],
      scripts: [],
      apiEndpoints: [],
      emails: new Set(),
      comments: [],
      inputFields: []
    };
    this.baseUrl = '';
    this.baseDomain = '';
    this.axiosInstance = axios.create({
      timeout: this.timeout,
      maxRedirects: 5,
      validateStatus: () => true,
      headers: { 'User-Agent': this.userAgent },
      httpsAgent: new https.Agent({ rejectUnauthorized: false })
    });
  }

  /**
   * Crawl a target URL and discover the full attack surface
   */
  async crawl(targetUrl, onProgress) {
    try {
      const parsed = new URL(targetUrl.startsWith('http') ? targetUrl : `https://${targetUrl}`);
      this.baseUrl = `${parsed.protocol}//${parsed.host}`;
      this.baseDomain = parsed.hostname;

      this.queue.push({ url: this.baseUrl + parsed.pathname, depth: 0 });
      if (parsed.pathname !== '/') {
        this.queue.push({ url: this.baseUrl + '/', depth: 0 });
      }

      let pageCount = 0;

      while (this.queue.length > 0 && pageCount < this.maxPages) {
        const { url, depth } = this.queue.shift();

        if (this.visited.has(url) || depth > this.maxDepth) continue;
        this.visited.add(url);

        if (onProgress) onProgress(`Crawling [${pageCount + 1}/${this.maxPages}]: ${url}`);

        try {
          const response = await this.axiosInstance.get(url);
          pageCount++;

          const pageInfo = {
            url,
            status: response.status,
            contentType: response.headers['content-type'] || '',
            size: (response.data || '').length,
            depth
          };
          this.results.pages.push(pageInfo);

          // Only parse HTML responses
          if (pageInfo.contentType.includes('text/html') && typeof response.data === 'string') {
            this._parseHTML(response.data, url, depth);
          }

          // Extract params from URL itself
          this._extractUrlParams(url);

        } catch (e) {
          // Skip unreachable pages
        }
      }

      // Deduplicate parameters
      this.results.parameters = [...this.results.parameters];
      this.results.emails = [...this.results.emails];

      if (onProgress) onProgress(`Crawl complete: ${pageCount} pages, ${this.results.forms.length} forms, ${this.results.parameters.length} parameters`);

      return this.results;
    } catch (error) {
      throw new Error(`Crawler error: ${error.message}`);
    }
  }

  /** Parse HTML page for links, forms, scripts, and parameters */
  _parseHTML(html, pageUrl, currentDepth) {
    const $ = cheerio.load(html);

    // Extract links
    $('a[href]').each((_, el) => {
      const href = $(el).attr('href');
      const resolved = this._resolveUrl(href, pageUrl);
      if (resolved && this._isSameDomain(resolved)) {
        if (!this.visited.has(resolved)) {
          this.queue.push({ url: resolved, depth: currentDepth + 1 });
        }
        this.results.links.push({ url: resolved, text: $(el).text().trim().substring(0, 100), from: pageUrl });
      }
    });

    // Extract forms (crucial for XSS/SQLi testing)
    $('form').each((_, form) => {
      const formInfo = {
        action: this._resolveUrl($(form).attr('action') || '', pageUrl),
        method: ($(form).attr('method') || 'GET').toUpperCase(),
        page: pageUrl,
        inputs: [],
        id: $(form).attr('id') || '',
        enctype: $(form).attr('enctype') || ''
      };

      $(form).find('input, textarea, select').each((_, input) => {
        const inputInfo = {
          name: $(input).attr('name') || '',
          type: $(input).attr('type') || $(input).prop('tagName').toLowerCase(),
          value: $(input).attr('value') || '',
          placeholder: $(input).attr('placeholder') || '',
          required: $(input).attr('required') !== undefined
        };
        if (inputInfo.name) {
          formInfo.inputs.push(inputInfo);
          this.results.parameters.add(inputInfo.name);
          this.results.inputFields.push({
            ...inputInfo,
            page: pageUrl,
            formAction: formInfo.action,
            formMethod: formInfo.method
          });
        }
      });

      if (formInfo.inputs.length > 0) {
        this.results.forms.push(formInfo);
      }
    });

    // Extract script sources
    $('script[src]').each((_, el) => {
      const src = this._resolveUrl($(el).attr('src'), pageUrl);
      if (src) this.results.scripts.push(src);
    });

    // Find API endpoints in JavaScript
    const scriptContent = $('script:not([src])').text();
    const apiPatterns = [
      /['"`](\/api\/[^'"`\s]+)['"`]/g,
      /['"`](\/v[0-9]+\/[^'"`\s]+)['"`]/g,
      /fetch\s*\(\s*['"`]([^'"`]+)['"`]/g,
      /axios\.[a-z]+\s*\(\s*['"`]([^'"`]+)['"`]/g,
      /\.ajax\s*\(\s*\{[^}]*url\s*:\s*['"`]([^'"`]+)['"`]/g,
      /['"`](\/graphql)['"`]/gi
    ];

    for (const pattern of apiPatterns) {
      let match;
      while ((match = pattern.exec(scriptContent)) !== null) {
        const endpoint = this._resolveUrl(match[1], pageUrl);
        if (endpoint && !this.results.apiEndpoints.includes(endpoint)) {
          this.results.apiEndpoints.push(endpoint);
        }
      }
    }

    // Extract emails
    const emailPattern = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
    const emailMatches = html.match(emailPattern) || [];
    emailMatches.forEach(email => this.results.emails.add(email));

    // Extract URL parameters from all links
    $('a[href], form[action]').each((_, el) => {
      const href = $(el).attr('href') || $(el).attr('action') || '';
      this._extractUrlParams(href);
    });

    // Find HTML comments (often contain sensitive info)
    const commentPattern = /<!--([\s\S]*?)-->/g;
    let commentMatch;
    while ((commentMatch = commentPattern.exec(html)) !== null) {
      const comment = commentMatch[1].trim();
      if (comment.length > 5 && comment.length < 500) {
        this.results.comments.push({ content: comment, page: pageUrl });
      }
    }
  }

  /** Extract URL parameters */
  _extractUrlParams(urlStr) {
    try {
      const parsed = new URL(urlStr, this.baseUrl);
      for (const [key] of parsed.searchParams) {
        this.results.parameters.add(key);
      }
    } catch (e) { /* ignore invalid URLs */ }
  }

  /** Resolve relative URLs */
  _resolveUrl(href, base) {
    if (!href) return null;
    try {
      // Skip non-HTTP links
      if (href.startsWith('javascript:') || href.startsWith('mailto:') ||
          href.startsWith('tel:') || href.startsWith('#') || href.startsWith('data:')) {
        return null;
      }
      const resolved = new URL(href, base);
      // Remove fragments
      resolved.hash = '';
      return resolved.toString();
    } catch (e) {
      return null;
    }
  }

  /** Check if URL is on the same domain */
  _isSameDomain(url) {
    try {
      const parsed = new URL(url);
      return parsed.hostname === this.baseDomain ||
             parsed.hostname.endsWith('.' + this.baseDomain);
    } catch (e) {
      return false;
    }
  }
}

module.exports = Crawler;
