/**
 * Code Scanner — Static code analysis with both pattern matching
 * and AI-powered deep analysis for unknown vulnerabilities and logic flaws.
 */

const config = require('../config');

class CodeScanner {
  constructor() {
    this.patterns = config.scanner.dangerousPatterns;
  }

  /**
   * Perform static analysis on code
   * Returns pattern-based findings + metadata for AI analysis
   */
  analyze(code, language = 'auto') {
    const results = {
      timestamp: new Date().toISOString(),
      language: language !== 'auto' ? language : this._detectLanguage(code),
      lines: code.split('\n').length,
      findings: [],
      metadata: {
        has_database_ops: false,
        has_auth_logic: false,
        has_file_ops: false,
        has_network_ops: false,
        has_user_input: false,
        has_crypto: false,
        complexity: 'low'
      }
    };

    // Run pattern-based detection
    results.findings.push(...this._checkSQLInjection(code));
    results.findings.push(...this._checkXSS(code));
    results.findings.push(...this._checkHardcodedSecrets(code));
    results.findings.push(...this._checkInsecureFunctions(code));
    results.findings.push(...this._checkPathTraversal(code));
    results.findings.push(...this._checkAuthentication(code));
    results.findings.push(...this._checkAdditionalPatterns(code));

    // Extract metadata for AI analysis
    results.metadata = this._extractMetadata(code);

    // Assign IDs
    results.findings.forEach((f, i) => {
      f.id = `PATTERN-${String(i + 1).padStart(3, '0')}`;
    });

    return results;
  }

  /** Check for SQL injection patterns */
  _checkSQLInjection(code) {
    const findings = [];

    for (const pattern of this.patterns.sqlInjection) {
      const matches = code.match(pattern);
      if (matches) {
        for (const match of matches) {
          const lineNum = this._findLine(code, match);
          findings.push({
            title: 'Potential SQL Injection',
            severity: 'critical',
            category: 'Injection (OWASP A03)',
            cwe: 'CWE-89',
            location: `Line ${lineNum}`,
            description: `User input appears to be concatenated directly into a SQL query: "${this._truncate(match, 100)}"`,
            impact: 'An attacker could execute arbitrary SQL commands, potentially reading, modifying, or deleting database data.',
            remediation: 'Use parameterized queries or prepared statements instead of string concatenation.',
            type: 'known',
            confidence: 'medium'
          });
        }
      }
    }

    return findings;
  }

  /** Check for XSS patterns */
  _checkXSS(code) {
    const findings = [];

    for (const pattern of this.patterns.xss) {
      const matches = code.match(pattern);
      if (matches) {
        for (const match of matches) {
          const lineNum = this._findLine(code, match);
          findings.push({
            title: 'Potential Cross-Site Scripting (XSS)',
            severity: 'high',
            category: 'XSS (OWASP A07)',
            cwe: 'CWE-79',
            location: `Line ${lineNum}`,
            description: `Unsafe DOM manipulation detected: "${this._truncate(match, 100)}". User-controlled data may be inserted into HTML without sanitization.`,
            impact: 'An attacker could inject malicious scripts that execute in victims\' browsers, stealing session tokens, credentials, or performing actions on behalf of users.',
            remediation: 'Use textContent instead of innerHTML. If HTML is required, sanitize with a library like DOMPurify.',
            type: 'known',
            confidence: 'medium'
          });
        }
      }
    }

    return findings;
  }

  /** Check for hardcoded secrets */
  _checkHardcodedSecrets(code) {
    const findings = [];

    for (const pattern of this.patterns.hardcodedSecrets) {
      const matches = code.match(pattern);
      if (matches) {
        for (const match of matches) {
          const lineNum = this._findLine(code, match);
          // Mask the secret in the output
          const masked = match.replace(/(['"])[A-Za-z0-9+/=_\-]{4,}(['"])/g, '$1****REDACTED****$2');
          findings.push({
            title: 'Hardcoded Secret/Credential',
            severity: 'critical',
            category: 'Security Misconfiguration (OWASP A05)',
            cwe: 'CWE-798',
            location: `Line ${lineNum}`,
            description: `A credential or secret appears to be hardcoded: "${this._truncate(masked, 100)}"`,
            impact: 'Hardcoded secrets in source code can be extracted by anyone with access to the codebase, leading to unauthorized access.',
            remediation: 'Move secrets to environment variables or a secrets manager (e.g., AWS Secrets Manager, HashiCorp Vault). Never commit secrets to version control.',
            type: 'known',
            confidence: 'high'
          });
        }
      }
    }

    return findings;
  }

  /** Check for insecure function usage */
  _checkInsecureFunctions(code) {
    const findings = [];

    const functionChecks = [
      { pattern: /\beval\s*\(/g, name: 'eval()', severity: 'critical', cwe: 'CWE-95',
        desc: 'eval() executes arbitrary code, enabling code injection attacks.' },
      { pattern: /\bexec\s*\(\s*(?:req|request|input|user|`)/gi, name: 'exec() with user input', severity: 'critical', cwe: 'CWE-78',
        desc: 'Command execution with user input enables OS command injection.' },
      { pattern: /\bFunction\s*\(/g, name: 'Function constructor', severity: 'high', cwe: 'CWE-95',
        desc: 'The Function constructor can execute arbitrary code, similar to eval().' },
      { pattern: /pickle\.loads?\s*\(/g, name: 'pickle deserialization', severity: 'critical', cwe: 'CWE-502',
        desc: 'Python pickle deserialization of untrusted data can lead to arbitrary code execution.' },
      { pattern: /yaml\.load\s*\([^)]*\)/g, name: 'Unsafe YAML loading', severity: 'high', cwe: 'CWE-502',
        desc: 'yaml.load() without SafeLoader can execute arbitrary Python code.' },
    ];

    for (const check of functionChecks) {
      const matches = code.match(check.pattern);
      if (matches) {
        for (const match of matches) {
          const lineNum = this._findLine(code, match);
          findings.push({
            title: `Insecure Function: ${check.name}`,
            severity: check.severity,
            category: 'Injection',
            cwe: check.cwe,
            location: `Line ${lineNum}`,
            description: check.desc + ` Found: "${this._truncate(match, 80)}"`,
            impact: 'An attacker could execute arbitrary code on the server or client.',
            remediation: `Avoid using ${check.name}. Use safer alternatives.`,
            type: 'known',
            confidence: 'high'
          });
        }
      }
    }

    return findings;
  }

  /** Check for path traversal patterns */
  _checkPathTraversal(code) {
    const findings = [];

    // Check for user input in file operations
    const fileOpPattern = /(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|unlink|readdir)\s*\(\s*(?:req|request|input|user|params|query|body)/gi;
    const matches = code.match(fileOpPattern);
    if (matches) {
      for (const match of matches) {
        const lineNum = this._findLine(code, match);
        findings.push({
          title: 'Path Traversal / Local File Inclusion Risk',
          severity: 'high',
          category: 'Path Traversal (OWASP A01)',
          cwe: 'CWE-22',
          location: `Line ${lineNum}`,
          description: `File system operation using user-controlled input: "${this._truncate(match, 100)}"`,
          impact: 'An attacker could read or write arbitrary files on the server using ../ sequences.',
          remediation: 'Validate and sanitize file paths. Use path.resolve() and verify the resolved path is within the expected directory.',
          type: 'known',
          confidence: 'medium'
        });
      }
    }

    return findings;
  }

  /** Check authentication patterns */
  _checkAuthentication(code) {
    const findings = [];

    // Weak hashing
    if (/md5\s*\(/gi.test(code)) {
      findings.push({
        title: 'Weak Hashing Algorithm (MD5)',
        severity: 'high',
        category: 'Cryptographic Failures (OWASP A02)',
        cwe: 'CWE-328',
        location: this._findLineByPattern(code, /md5\s*\(/gi),
        description: 'MD5 is cryptographically broken and should not be used for password hashing or security-sensitive operations.',
        impact: 'Passwords hashed with MD5 can be cracked quickly using rainbow tables or GPU-powered brute force.',
        remediation: 'Use bcrypt, scrypt, or Argon2 for password hashing. Use SHA-256+ for integrity checks.',
        type: 'known',
        confidence: 'high'
      });
    }

    if (/sha1\s*\(/gi.test(code)) {
      findings.push({
        title: 'Weak Hashing Algorithm (SHA-1)',
        severity: 'medium',
        category: 'Cryptographic Failures (OWASP A02)',
        cwe: 'CWE-328',
        location: this._findLineByPattern(code, /sha1\s*\(/gi),
        description: 'SHA-1 is considered weak for security purposes due to practical collision attacks.',
        impact: 'SHA-1 hashes can be forged in targeted attacks.',
        remediation: 'Use SHA-256 or stronger for hashing. Use bcrypt/Argon2 for passwords.',
        type: 'known',
        confidence: 'high'
      });
    }

    // JWT with none algorithm
    if (/algorithm.*none|alg.*none/gi.test(code)) {
      findings.push({
        title: 'JWT "none" Algorithm Allowed',
        severity: 'critical',
        category: 'Broken Authentication (OWASP A07)',
        cwe: 'CWE-345',
        location: this._findLineByPattern(code, /algorithm.*none|alg.*none/gi),
        description: 'JWT configured to allow the "none" algorithm, which means tokens can be forged without any signature.',
        impact: 'An attacker can create arbitrary JWT tokens and impersonate any user.',
        remediation: 'Explicitly specify allowed algorithms (e.g., RS256, ES256). Never allow the "none" algorithm.',
        type: 'known',
        confidence: 'high'
      });
    }

    return findings;
  }

  /** Additional security pattern checks */
  _checkAdditionalPatterns(code) {
    const findings = [];

    // CORS wildcard in code
    if (/cors\(\s*\{[\s\S]*?origin\s*:\s*(?:true|['"]\*['"])/gi.test(code)) {
      findings.push({
        title: 'Permissive CORS Configuration in Code',
        severity: 'medium',
        category: 'Security Misconfiguration',
        cwe: 'CWE-346',
        location: this._findLineByPattern(code, /cors|origin/gi),
        description: 'CORS is configured to allow all origins, which can expose APIs to cross-origin attacks.',
        remediation: 'Restrict CORS to specific trusted domains.',
        type: 'known',
        confidence: 'medium'
      });
    }

    // Debug mode in production
    if (/debug\s*[:=]\s*(?:true|True|1|['"]true['"])/gi.test(code)) {
      findings.push({
        title: 'Debug Mode Enabled',
        severity: 'medium',
        category: 'Security Misconfiguration (OWASP A05)',
        cwe: 'CWE-489',
        location: this._findLineByPattern(code, /debug\s*[:=]/gi),
        description: 'Debug mode appears to be enabled. This typically exposes detailed error messages, stack traces, and internal state.',
        remediation: 'Disable debug mode in production environments.',
        type: 'known',
        confidence: 'low'
      });
    }

    // Disabled SSL verification
    if (/rejectUnauthorized\s*:\s*false|verify\s*[:=]\s*false|VERIFY_NONE|SSL_VERIFY_NONE/gi.test(code)) {
      findings.push({
        title: 'SSL Certificate Verification Disabled',
        severity: 'high',
        category: 'Transport Security',
        cwe: 'CWE-295',
        location: this._findLineByPattern(code, /rejectUnauthorized|verify.*false|VERIFY_NONE/gi),
        description: 'SSL certificate verification is disabled, making connections vulnerable to man-in-the-middle attacks.',
        remediation: 'Enable SSL certificate verification. Only disable for local development with proper safeguards.',
        type: 'known',
        confidence: 'high'
      });
    }

    // Error messages exposing internals
    if (/res\.(?:send|json)\s*\(\s*(?:err|error|e)(?:\.message|\.stack)?/gi.test(code)) {
      findings.push({
        title: 'Error Details Exposed to Client',
        severity: 'medium',
        category: 'Information Disclosure',
        cwe: 'CWE-209',
        location: this._findLineByPattern(code, /res\.(?:send|json)\s*\(\s*(?:err|error)/gi),
        description: 'Internal error details are sent directly to the client, potentially exposing stack traces, file paths, and internal state.',
        remediation: 'Return generic error messages to clients. Log detailed errors server-side.',
        type: 'known',
        confidence: 'medium'
      });
    }

    return findings;
  }

  /** Extract metadata about the code for AI context */
  _extractMetadata(code) {
    return {
      has_database_ops: /(?:query|select|insert|update|delete|mongoose|sequelize|prisma|knex|typeorm)/i.test(code),
      has_auth_logic: /(?:login|auth|session|jwt|token|password|bcrypt|oauth|passport)/i.test(code),
      has_file_ops: /(?:readFile|writeFile|createReadStream|fs\.|multer|upload)/i.test(code),
      has_network_ops: /(?:axios|fetch|http|request|curl|socket|websocket)/i.test(code),
      has_user_input: /(?:req\.body|req\.query|req\.params|request\.|input|formData|getElementById)/i.test(code),
      has_crypto: /(?:crypto|bcrypt|hash|encrypt|decrypt|cipher|hmac)/i.test(code),
      has_process_exec: /(?:exec|spawn|fork|child_process)/i.test(code),
      complexity: this._estimateComplexity(code)
    };
  }

  /** Estimate code complexity */
  _estimateComplexity(code) {
    const lines = code.split('\n').length;
    const conditions = (code.match(/if\s*\(|else|switch|case|\?.*:/g) || []).length;
    const loops = (code.match(/for\s*\(|while\s*\(|\.forEach|\.map|\.reduce/g) || []).length;
    const functions = (code.match(/function\s|=>\s*\{|async\s/g) || []).length;

    const score = conditions + loops * 2 + functions;
    if (score > 50 || lines > 500) return 'high';
    if (score > 20 || lines > 200) return 'medium';
    return 'low';
  }

  /** Find the line number where a match occurs */
  _findLine(code, match) {
    const index = code.indexOf(match);
    if (index === -1) return 'Unknown';
    return `Line ${code.substring(0, index).split('\n').length}`;
  }

  /** Find line by regex pattern */
  _findLineByPattern(code, pattern) {
    const match = pattern.exec(code);
    if (!match) return 'Unknown';
    return `Line ${code.substring(0, match.index).split('\n').length}`;
  }

  /** Truncate string for display */
  _truncate(str, maxLen) {
    if (str.length <= maxLen) return str;
    return str.substring(0, maxLen) + '...';
  }

  /** Detect programming language from code */
  _detectLanguage(code) {
    if (/import\s+React|from\s+['"]react['"]/i.test(code)) return 'JavaScript (React)';
    if (/const\s+\w+\s*=\s*require|module\.exports/i.test(code)) return 'JavaScript (Node.js)';
    if (/def\s+\w+\s*\(|import\s+\w+|from\s+\w+\s+import/i.test(code)) return 'Python';
    if (/public\s+class|System\.out|import\s+java/i.test(code)) return 'Java';
    if (/func\s+\w+|package\s+main|import\s+"fmt"/i.test(code)) return 'Go';
    if (/fn\s+\w+|let\s+mut|use\s+std/i.test(code)) return 'Rust';
    if (/<\?php|namespace\s+\w+;/i.test(code)) return 'PHP';
    if (/using\s+System|namespace\s+\w+\s*\{/i.test(code)) return 'C#';
    if (/interface\s+\w+|type\s+\w+\s*=/i.test(code)) return 'TypeScript';
    if (/<html|<div|<script/i.test(code)) return 'HTML/JavaScript';
    return 'Unknown';
  }
}

module.exports = CodeScanner;
