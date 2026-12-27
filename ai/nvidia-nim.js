/**
 * NVIDIA NIM AI Client
 * Uses the OpenAI-compatible endpoint at integrate.api.nvidia.com
 * Specializes in deep code analysis and vulnerability pattern detection.
 */

const axios = require('axios');
const config = require('../config');
const RateLimiter = require('../utils/rate-limiter');

class NvidiaNimClient {
  constructor(apiKey) {
    this.apiKey = apiKey || config.ai.nvidia.apiKey;
    this.baseUrl = config.ai.nvidia.baseUrl;
    this.model = config.ai.nvidia.model;
    this.maxTokens = config.ai.nvidia.maxTokens;
    this.rateLimiter = new RateLimiter('nvidia-nim', config.ai.nvidia.rateLimit);
  }

  /** Check if the client has a valid API key configured */
  isConfigured() {
    return this.apiKey && this.apiKey.length > 5 && this.apiKey !== 'nvapi-your-key-here';
  }

  /** Send a chat completion request to NVIDIA NIM */
  async chat(messages, options = {}) {
    if (!this.isConfigured()) {
      throw new Error('NVIDIA NIM API key not configured');
    }

    return this.rateLimiter.execute(async () => {
      try {
        const response = await axios.post(
          `${this.baseUrl}/chat/completions`,
          {
            model: options.model || this.model,
            messages,
            max_tokens: options.maxTokens || this.maxTokens,
            temperature: options.temperature || 0.1, // Low temp for analysis precision
            top_p: 0.9,
            stream: false
          },
          {
            headers: {
              'Authorization': `Bearer ${this.apiKey}`,
              'Content-Type': 'application/json'
            },
            timeout: 60000
          }
        );

        return response.data.choices[0].message.content;
      } catch (error) {
        const msg = error.response?.data?.error?.message || error.message;
        console.error(`[NVIDIA NIM] Error: ${msg}`);
        throw new Error(`NVIDIA NIM API error: ${msg}`);
      }
    });
  }

  /**
   * Analyze code for security vulnerabilities — both known patterns and unknown/logic flaws.
   * This is the core analysis that goes beyond pattern matching.
   */
  async analyzeCode(code, language = 'auto') {
    const messages = [
      {
        role: 'system',
        content: `You are an elite security researcher and penetration tester. Your task is to perform an exhaustive security audit of the provided code. You must find BOTH:

1. **Known vulnerability patterns** (OWASP Top 10, CWE entries): SQL injection, XSS, CSRF, SSRF, insecure deserialization, broken authentication, etc.
2. **Unknown/novel vulnerabilities and logical loopholes**: Business logic flaws, race conditions, timing attacks, edge cases in validation, implicit trust assumptions, data flow issues, authorization bypass through indirect paths, integer overflow/underflow, improper error handling that leaks state, inconsistent security boundary enforcement.

For EACH vulnerability found, respond in this exact JSON format:
{
  "vulnerabilities": [
    {
      "id": "VULN-001",
      "title": "Short descriptive title",
      "type": "known|unknown|logic_flaw",
      "severity": "critical|high|medium|low|info",
      "category": "OWASP category or custom",
      "cwe": "CWE-XXX if applicable",
      "location": "file/line reference or code snippet",
      "description": "Detailed explanation of the vulnerability",
      "impact": "What an attacker could achieve",
      "proof_of_concept": "Step-by-step exploitation scenario",
      "remediation": "Specific fix recommendation with code example",
      "confidence": "high|medium|low"
    }
  ],
  "summary": "Overall security posture assessment",
  "risk_score": 0-100
}`
      },
      {
        role: 'user',
        content: `Analyze this ${language !== 'auto' ? language : ''} code for ALL security vulnerabilities, including unknown patterns and logical loopholes:\n\n\`\`\`\n${code}\n\`\`\``
      }
    ];

    const response = await this.chat(messages);
    return this._parseAnalysisResponse(response);
  }

  /**
   * Analyze website scan results for deeper vulnerability insights
   */
  async analyzeWebFindings(scanResults) {
    const messages = [
      {
        role: 'system',
        content: `You are a senior web application security analyst. Analyze these automated scan results and provide deeper insights. Look for:

1. **Vulnerability chains** — How multiple low-severity findings could be combined for high-impact attacks
2. **Missing protections** — Security controls that should exist but aren't detected
3. **Business logic implications** — How the site's architecture could be exploited
4. **Unknown attack vectors** — Novel approaches an attacker might take based on the technology stack and configuration

Respond in this JSON format:
{
  "deep_findings": [
    {
      "id": "DEEP-001",
      "title": "Finding title",
      "type": "chain_attack|missing_control|logic_flaw|novel_vector",
      "severity": "critical|high|medium|low|info",
      "description": "Detailed explanation",
      "attack_scenario": "How this could be exploited in practice",
      "evidence": "What from the scan data supports this finding",
      "remediation": "Fix recommendation"
    }
  ],
  "attack_surface_assessment": "Overall assessment of the attack surface",
  "priority_actions": ["Top 3 things to fix immediately"]
}`
      },
      {
        role: 'user',
        content: `Analyze these website security scan results:\n\n${JSON.stringify(scanResults, null, 2)}`
      }
    ];

    const response = await this.chat(messages, { maxTokens: 6000 });
    return this._parseAnalysisResponse(response);
  }

  /** Parse and clean the AI response, extracting JSON */
  _parseAnalysisResponse(response) {
    try {
      // Try to extract JSON from the response
      const jsonMatch = response.match(/\{[\s\S]*\}/);
      if (jsonMatch) {
        return JSON.parse(jsonMatch[0]);
      }
      // If no JSON found, return the raw response wrapped
      return { raw_analysis: response, vulnerabilities: [], parse_error: true };
    } catch (e) {
      return { raw_analysis: response, vulnerabilities: [], parse_error: true };
    }
  }

  /** Get rate limiter status */
  getStatus() {
    return {
      configured: this.isConfigured(),
      model: this.model,
      ...this.rateLimiter.getStatus()
    };
  }
}

module.exports = NvidiaNimClient;
