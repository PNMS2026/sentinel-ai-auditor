require('dotenv').config();

module.exports = {
  server: {
    port: process.env.PORT || 3000,
    host: '0.0.0.0'
  },

  ai: {
    nvidia: {
      apiKey: process.env.NVIDIA_NIM_API_KEY || '',
      baseUrl: 'https://integrate.api.nvidia.com/v1',
      model: process.env.NVIDIA_MODEL || 'deepseek-ai/deepseek-r1',
      maxTokens: 4096,
      rateLimit: { maxRequests: 35, windowMs: 60000 } // ~35 req/min to stay safe
    },
    gemini: {
      apiKey: process.env.GEMINI_API_KEY || '',
      baseUrl: 'https://generativelanguage.googleapis.com/v1beta',
      model: process.env.GEMINI_MODEL || 'gemini-2.0-flash',
      maxTokens: 8192,
      rateLimit: { maxRequests: 12, windowMs: 60000 } // ~12 req/min to stay safe
    }
  },

  scanner: {
    timeout: 15000,        // HTTP request timeout in ms
    maxDepth: 3,           // Max crawl depth for URL scanning
    maxPages: 20,          // Max pages to crawl per scan
    userAgent: 'AI-Security-Auditor/1.0 (Authorized Security Scan)',
    securityHeaders: [
      'content-security-policy',
      'x-content-type-options',
      'x-frame-options',
      'strict-transport-security',
      'x-xss-protection',
      'referrer-policy',
      'permissions-policy',
      'cross-origin-opener-policy',
      'cross-origin-resource-policy',
      'cross-origin-embedder-policy'
    ],
    // Patterns that indicate potential vulnerabilities in code
    dangerousPatterns: {
      sqlInjection: [
        /['"]?\s*\+\s*(?:req\.(?:body|query|params)|request\.|input|user)/gi,
        /(?:execute|query|prepare)\s*\(\s*['"`].*?\$\{/gi,
        /(?:SELECT|INSERT|UPDATE|DELETE|DROP|UNION).*(?:\+|concat)/gi,
        /\.raw\s*\(\s*['"`].*?\$\{/gi
      ],
      xss: [
        /innerHTML\s*=\s*(?!['"`]\s*['"`])/gi,
        /document\.write\s*\(/gi,
        /\.html\s*\(\s*(?:req|request|input|user|data)/gi,
        /dangerouslySetInnerHTML/gi,
        /v-html\s*=/gi,
        /\{\{.*?\|.*?safe\s*\}\}/gi
      ],
      hardcodedSecrets: [
        /(?:api[_-]?key|apikey|secret|password|passwd|token|auth)[\s]*[:=][\s]*['"][A-Za-z0-9+/=_\-]{8,}['"]/gi,
        /(?:AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}/g,  // AWS keys
        /ghp_[A-Za-z0-9]{36}/g,  // GitHub tokens
        /sk-[A-Za-z0-9]{32,}/g   // OpenAI-style keys
      ],
      insecureFunctions: [
        /\beval\s*\(/g,
        /\bexec\s*\(/g,
        /\bchild_process/g,
        /\bFunction\s*\(/g,
        /\bsetTimeout\s*\(\s*['"`]/g,
        /\bsetInterval\s*\(\s*['"`]/g,
        /pickle\.loads?\s*\(/g,
        /yaml\.load\s*\(/g,
        /deserialize\s*\(/gi
      ],
      pathTraversal: [
        /\.\.\//g,
        /(?:readFile|readFileSync|createReadStream)\s*\(\s*(?:req|request|input|user)/gi,
        /path\.(?:join|resolve)\s*\(\s*(?:req|request|input|user)/gi
      ],
      authentication: [
        /(?:password|secret)\s*===?\s*['"][^'"]+['"]/gi,
        /md5\s*\(/gi,
        /sha1\s*\(/gi,
        /jwt\.(?:sign|verify)\s*\([^)]*(?:algorithm\s*:\s*['"]none|HS256)/gi
      ]
    }
  },

  reports: {
    outputDir: './reports/output',
    companyInfoPlaceholder: '[COMPANY NAME]'
  }
};
