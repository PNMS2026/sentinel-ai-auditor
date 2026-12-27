/**
 * Google Gemini AI Client
 * Uses the Gemini REST API for vulnerability reasoning and report generation.
 * Complements NVIDIA NIM by providing a second perspective on security findings.
 */

const axios = require('axios');
const config = require('../config');
const RateLimiter = require('../utils/rate-limiter');

class GeminiClient {
  constructor(apiKey) {
    this.apiKey = apiKey || config.ai.gemini.apiKey;
    this.baseUrl = config.ai.gemini.baseUrl;
    this.model = config.ai.gemini.model;
    this.maxTokens = config.ai.gemini.maxTokens;
    this.rateLimiter = new RateLimiter('gemini', config.ai.gemini.rateLimit);
  }

  /** Check if the client has a valid API key configured */
  isConfigured() {
    return this.apiKey && this.apiKey.length > 5 && this.apiKey !== 'your-gemini-key-here';
  }

  /** Send a generate content request to Gemini */
  async generate(prompt, options = {}) {
    if (!this.isConfigured()) {
      throw new Error('Gemini API key not configured');
    }

    return this.rateLimiter.execute(async () => {
      try {
        const model = options.model || this.model;
        const response = await axios.post(
          `${this.baseUrl}/models/${model}:generateContent?key=${this.apiKey}`,
          {
            contents: [
              {
                parts: [{ text: prompt }]
              }
            ],
            generationConfig: {
              temperature: options.temperature || 0.1,
              topP: 0.9,
              maxOutputTokens: options.maxTokens || this.maxTokens
            },
            safetySettings: [
              { category: 'HARM_CATEGORY_DANGEROUS_CONTENT', threshold: 'BLOCK_NONE' },
              { category: 'HARM_CATEGORY_HARASSMENT', threshold: 'BLOCK_NONE' },
              { category: 'HARM_CATEGORY_HATE_SPEECH', threshold: 'BLOCK_NONE' },
              { category: 'HARM_CATEGORY_SEXUALLY_EXPLICIT', threshold: 'BLOCK_NONE' }
            ]
          },
          {
            headers: { 'Content-Type': 'application/json' },
            timeout: 60000
          }
        );

        const candidate = response.data.candidates?.[0];
        if (!candidate || !candidate.content?.parts?.[0]?.text) {
          throw new Error('Empty response from Gemini');
        }
        return candidate.content.parts[0].text;
      } catch (error) {
        const msg = error.response?.data?.error?.message || error.message;
        console.error(`[Gemini] Error: ${msg}`);
        throw new Error(`Gemini API error: ${msg}`);
      }
    });
  }

  /**
   * Analyze code for security vulnerabilities — focuses on reasoning about
   * logic flaws and unknown vulnerability patterns
   */
  async analyzeCode(code, language = 'auto') {
    const prompt = `You are a world-class application security expert performing a comprehensive security audit. Analyze the following code for ALL types of security vulnerabilities.

CRITICAL: Go BEYOND standard pattern matching. Specifically look for:

1. **Standard Vulnerabilities**: SQL injection, XSS, CSRF, SSRF, path traversal, insecure deserialization
2. **Logic Flaws & Loopholes**: Business logic bypasses, race conditions, TOCTOU bugs, improper state management, missing authorization checks on edge cases
3. **Data Flow Issues**: Where user input flows through the system and could reach sensitive operations unchecked
4. **Implicit Trust**: Places where the code assumes data is safe without validation
5. **Cryptographic Weaknesses**: Weak algorithms, improper key management, predictable randomness
6. **Error Handling Exploits**: How error conditions could be triggered to leak information or bypass controls
7. **Dependency Risks**: Known vulnerable patterns in common libraries

For EACH vulnerability found, use this exact JSON format:
{
  "vulnerabilities": [
    {
      "id": "VULN-001",
      "title": "Short descriptive title",
      "type": "known|unknown|logic_flaw",
      "severity": "critical|high|medium|low|info",
      "category": "OWASP category or custom category",
      "cwe": "CWE-XXX if applicable",
      "location": "line reference or code snippet",
      "description": "Detailed explanation of the vulnerability",
      "impact": "What an attacker could achieve by exploiting this",
      "proof_of_concept": "Step-by-step exploitation scenario or attack payload",
      "remediation": "Specific fix with code example if possible",
      "confidence": "high|medium|low"
    }
  ],
  "summary": "Overall security posture assessment",
  "risk_score": 0-100,
  "logic_analysis": "Analysis of business logic and data flow security"
}

Code to analyze (${language !== 'auto' ? language : 'detect language automatically'}):

\`\`\`
${code}
\`\`\``;

    const response = await this.generate(prompt);
    return this._parseAnalysisResponse(response);
  }

  /**
   * Analyze website scan results for deeper insights
   */
  async analyzeWebFindings(scanResults) {
    const prompt = `You are a senior penetration tester reviewing automated scan results for a website. Provide a deep-dive analysis that goes beyond what automated tools can detect.

Focus on:
1. **Attack Chains**: How can multiple findings be combined for maximum impact?
2. **Hidden Vulnerabilities**: Based on the technology stack and configuration, what vulnerabilities likely exist that the scanner couldn't detect?
3. **Logic Loopholes**: Based on the site structure, what business logic attacks might be possible?
4. **Configuration Weaknesses**: What server/application misconfigurations suggest deeper issues?
5. **Information Leakage Assessment**: What information could an attacker gather from the scan data?

Respond in this JSON format:
{
  "deep_findings": [
    {
      "id": "DEEP-001",
      "title": "Finding title",
      "type": "chain_attack|missing_control|logic_flaw|novel_vector",
      "severity": "critical|high|medium|low|info",
      "description": "Detailed explanation",
      "attack_scenario": "Realistic exploitation scenario",
      "evidence": "Supporting evidence from scan data",
      "remediation": "Fix recommendation"
    }
  ],
  "attack_surface_assessment": "Overall assessment",
  "priority_actions": ["Immediate actions needed"],
  "hidden_risks": "Risks that likely exist but couldn't be verified"
}

Scan Results:
${JSON.stringify(scanResults, null, 2)}`;

    const response = await this.generate(prompt, { maxTokens: 8000 });
    return this._parseAnalysisResponse(response);
  }

  /**
   * Generate a professional bug bounty report narrative
   */
  async generateReportNarrative(findings) {
    const prompt = `You are writing a professional bug bounty report for submission to a company's security team. Based on the following vulnerability findings, write a comprehensive, professional report narrative.

The report should include:
1. **Executive Summary**: Brief overview for non-technical stakeholders
2. **Risk Assessment**: Overall risk rating with justification
3. **Detailed Findings**: For each vulnerability, write a clear description that a developer can understand and act on
4. **Remediation Roadmap**: Prioritized list of fixes with effort estimates
5. **Business Impact**: How these vulnerabilities could affect the business

Write in a professional, authoritative tone. Be specific and actionable.

Findings data:
${JSON.stringify(findings, null, 2)}`;

    return this.generate(prompt, { maxTokens: 8000, temperature: 0.3 });
  }

  /** Parse JSON from AI response */
  _parseAnalysisResponse(response) {
    try {
      const jsonMatch = response.match(/\{[\s\S]*\}/);
      if (jsonMatch) {
        return JSON.parse(jsonMatch[0]);
      }
      return { raw_analysis: response, vulnerabilities: [], parse_error: true };
    } catch (e) {
      return { raw_analysis: response, vulnerabilities: [], parse_error: true };
    }
  }

  /** Get status */
  getStatus() {
    return {
      configured: this.isConfigured(),
      model: this.model,
      ...this.rateLimiter.getStatus()
    };
  }
}

module.exports = GeminiClient;
