/**
 * Multi-Model AI Orchestrator
 * Cross-references findings from NVIDIA NIM and Gemini to:
 * - Reduce false positives (consensus-based validation)
 * - Discover unknown vulnerabilities through diverse AI perspectives
 * - Assign calibrated severity ratings
 */

const NvidiaNimClient = require('./nvidia-nim');
const GeminiClient = require('./gemini');

class MultiModelOrchestrator {
  constructor(nvidiaApiKey, geminiApiKey) {
    this.nvidia = new NvidiaNimClient(nvidiaApiKey);
    this.gemini = new GeminiClient(geminiApiKey);
  }

  /** Check which AI providers are available */
  getAvailableProviders() {
    const providers = [];
    if (this.nvidia.isConfigured()) providers.push('nvidia');
    if (this.gemini.isConfigured()) providers.push('gemini');
    return providers;
  }

  /**
   * Perform multi-model code analysis
   * Sends code to both models, cross-references results
   */
  async analyzeCode(code, language = 'auto', onProgress) {
    const providers = this.getAvailableProviders();
    if (providers.length === 0) {
      throw new Error('No AI providers configured. Please add at least one API key.');
    }

    const results = { nvidia: null, gemini: null };
    const errors = {};

    // Send to both models in parallel
    const tasks = [];

    if (providers.includes('nvidia')) {
      if (onProgress) onProgress('Sending code to NVIDIA NIM for deep analysis...');
      tasks.push(
        this.nvidia.analyzeCode(code, language)
          .then(r => { results.nvidia = r; })
          .catch(e => { errors.nvidia = e.message; })
      );
    }

    if (providers.includes('gemini')) {
      if (onProgress) onProgress('Sending code to Gemini for vulnerability reasoning...');
      tasks.push(
        this.gemini.analyzeCode(code, language)
          .then(r => { results.gemini = r; })
          .catch(e => { errors.gemini = e.message; })
      );
    }

    await Promise.all(tasks);

    if (onProgress) onProgress('Cross-referencing AI findings...');

    return this._crossReferenceResults(results, errors, 'code');
  }

  /**
   * Perform multi-model web scan analysis
   */
  async analyzeWebFindings(scanResults, onProgress) {
    const providers = this.getAvailableProviders();
    if (providers.length === 0) {
      throw new Error('No AI providers configured.');
    }

    const results = { nvidia: null, gemini: null };
    const errors = {};

    const tasks = [];

    if (providers.includes('nvidia')) {
      if (onProgress) onProgress('NVIDIA NIM analyzing web scan results...');
      tasks.push(
        this.nvidia.analyzeWebFindings(scanResults)
          .then(r => { results.nvidia = r; })
          .catch(e => { errors.nvidia = e.message; })
      );
    }

    if (providers.includes('gemini')) {
      if (onProgress) onProgress('Gemini reasoning about web vulnerabilities...');
      tasks.push(
        this.gemini.analyzeWebFindings(scanResults)
          .then(r => { results.gemini = r; })
          .catch(e => { errors.gemini = e.message; })
      );
    }

    await Promise.all(tasks);

    if (onProgress) onProgress('Cross-referencing multi-model results...');

    return this._crossReferenceResults(results, errors, 'web');
  }

  /**
   * Generate report narrative using the best available model
   */
  async generateReportNarrative(allFindings) {
    // Prefer Gemini for report writing (larger context, better prose)
    if (this.gemini.isConfigured()) {
      return this.gemini.generateReportNarrative(allFindings);
    }
    // Fall back to NVIDIA NIM
    if (this.nvidia.isConfigured()) {
      const messages = [
        {
          role: 'system',
          content: 'Write a professional bug bounty security report based on the provided findings. Include executive summary, detailed findings, risk assessment, and remediation roadmap.'
        },
        {
          role: 'user',
          content: `Generate a professional security report from these findings:\n${JSON.stringify(allFindings, null, 2)}`
        }
      ];
      return this.nvidia.chat(messages, { maxTokens: 6000, temperature: 0.3 });
    }
    throw new Error('No AI providers available for report generation');
  }

  /**
   * Cross-reference results from multiple AI models.
   * This is the core intelligence layer that:
   * - Merges deduplicated findings
   * - Flags consensus findings (found by both) as higher confidence
   * - Keeps unique findings from each model (catches what the other missed)
   * - Adjusts severity based on model agreement
   */
  _crossReferenceResults(results, errors, scanType) {
    const allVulns = [];
    const crossRefMap = new Map(); // Title hash → findings from each model

    // Collect vulnerabilities from NVIDIA NIM
    const nvidiaVulns = this._extractVulnerabilities(results.nvidia, 'nvidia');
    const geminiVulns = this._extractVulnerabilities(results.gemini, 'gemini');

    // Build cross-reference map by similarity
    for (const vuln of [...nvidiaVulns, ...geminiVulns]) {
      const key = this._generateFindingKey(vuln);
      if (!crossRefMap.has(key)) {
        crossRefMap.set(key, { sources: [], findings: [] });
      }
      const entry = crossRefMap.get(key);
      if (!entry.sources.includes(vuln._source)) {
        entry.sources.push(vuln._source);
      }
      entry.findings.push(vuln);
    }

    // Process cross-referenced findings
    let vulnIndex = 1;
    for (const [key, entry] of crossRefMap) {
      const primaryFinding = entry.findings[0];
      const isConsensus = entry.sources.length > 1;

      // Merge finding with cross-reference metadata
      const mergedVuln = {
        id: `VULN-${String(vulnIndex).padStart(3, '0')}`,
        title: primaryFinding.title || 'Unnamed Finding',
        type: primaryFinding.type || 'unknown',
        severity: this._calibrateSeverity(primaryFinding.severity, isConsensus),
        original_severity: primaryFinding.severity,
        category: primaryFinding.category || 'Uncategorized',
        cwe: primaryFinding.cwe || 'N/A',
        location: primaryFinding.location || 'See description',
        description: primaryFinding.description || '',
        impact: primaryFinding.impact || '',
        proof_of_concept: primaryFinding.proof_of_concept || '',
        remediation: primaryFinding.remediation || '',
        confidence: isConsensus ? 'high' : (primaryFinding.confidence || 'medium'),
        consensus: isConsensus,
        detected_by: entry.sources,
        // If we have multiple findings, add the alternate analysis
        alternate_analysis: entry.findings.length > 1
          ? entry.findings[1].description
          : null
      };

      allVulns.push(mergedVuln);
      vulnIndex++;
    }

    // Sort by severity (critical first)
    const severityOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    allVulns.sort((a, b) => (severityOrder[a.severity] || 5) - (severityOrder[b.severity] || 5));

    // Build summary
    const summary = {
      total_vulnerabilities: allVulns.length,
      by_severity: {
        critical: allVulns.filter(v => v.severity === 'critical').length,
        high: allVulns.filter(v => v.severity === 'high').length,
        medium: allVulns.filter(v => v.severity === 'medium').length,
        low: allVulns.filter(v => v.severity === 'low').length,
        info: allVulns.filter(v => v.severity === 'info').length
      },
      consensus_findings: allVulns.filter(v => v.consensus).length,
      unique_to_nvidia: allVulns.filter(v => v.detected_by.length === 1 && v.detected_by[0] === 'nvidia').length,
      unique_to_gemini: allVulns.filter(v => v.detected_by.length === 1 && v.detected_by[0] === 'gemini').length,
      models_used: Object.keys(results).filter(k => results[k] !== null),
      model_errors: errors,
      risk_score: this._calculateRiskScore(allVulns),
      scan_type: scanType
    };

    // Gather deep findings from web analysis
    let deepFindings = [];
    if (scanType === 'web') {
      if (results.nvidia?.deep_findings) deepFindings.push(...results.nvidia.deep_findings);
      if (results.gemini?.deep_findings) deepFindings.push(...results.gemini.deep_findings);
    }

    return {
      vulnerabilities: allVulns,
      deep_findings: deepFindings,
      summary,
      raw_results: {
        nvidia: results.nvidia ? { summary: results.nvidia.summary, risk_score: results.nvidia.risk_score } : null,
        gemini: results.gemini ? { summary: results.gemini.summary, risk_score: results.gemini.risk_score } : null
      }
    };
  }

  /** Extract vulnerabilities array from a model's response */
  _extractVulnerabilities(result, source) {
    if (!result) return [];
    const vulns = result.vulnerabilities || result.deep_findings || [];
    return vulns.map(v => ({ ...v, _source: source }));
  }

  /** Generate a normalized key for similarity matching */
  _generateFindingKey(vuln) {
    // Create a key based on the type/category + simplified title
    const title = (vuln.title || '').toLowerCase().replace(/[^a-z0-9]/g, '');
    const category = (vuln.category || vuln.type || '').toLowerCase().replace(/[^a-z0-9]/g, '');
    const cwe = (vuln.cwe || '').toLowerCase();
    // If CWE matches, it's likely the same finding
    if (cwe && cwe !== 'n/a') return `cwe:${cwe}`;
    // Otherwise use title + category similarity
    return `${category}:${title.substring(0, 30)}`;
  }

  /** Calibrate severity based on consensus */
  _calibrateSeverity(originalSeverity, isConsensus) {
    if (!originalSeverity) return 'medium';
    // If both models agree, maintain or elevate severity
    if (isConsensus) return originalSeverity;
    // Single model findings: downgrade critical to high (needs verification)
    if (originalSeverity === 'critical') return 'high';
    return originalSeverity;
  }

  /** Calculate overall risk score from findings */
  _calculateRiskScore(vulnerabilities) {
    if (vulnerabilities.length === 0) return 0;
    const weights = { critical: 25, high: 15, medium: 8, low: 3, info: 1 };
    let score = 0;
    for (const v of vulnerabilities) {
      score += weights[v.severity] || 1;
      if (v.consensus) score += 5; // Bonus for consensus findings
    }
    return Math.min(100, score);
  }

  /** Get status of all providers */
  getStatus() {
    return {
      nvidia: this.nvidia.getStatus(),
      gemini: this.gemini.getStatus(),
      available_providers: this.getAvailableProviders()
    };
  }
}

module.exports = MultiModelOrchestrator;
