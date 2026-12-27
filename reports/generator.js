/**
 * Report Generator — Creates professional bug bounty reports
 * in HTML and JSON formats.
 */

const fs = require('fs');
const path = require('path');

class ReportGenerator {
  constructor() {
    this.templatePath = path.join(__dirname, 'templates', 'report.html');
    this.outputDir = path.join(__dirname, 'output');

    // Ensure output directory exists
    if (!fs.existsSync(this.outputDir)) {
      fs.mkdirSync(this.outputDir, { recursive: true });
    }
  }

  /**
   * Generate a full security report
   */
  generate(scanData) {
    const report = {
      id: `RPT-${Date.now()}`,
      generated_at: new Date().toISOString(),
      target: scanData.target || 'Code Analysis',
      scan_type: scanData.scan_type || 'mixed',
      executive_summary: this._buildExecutiveSummary(scanData),
      risk_rating: this._calculateRiskRating(scanData),
      vulnerabilities: scanData.vulnerabilities || [],
      deep_findings: scanData.deep_findings || [],
      model_summary: scanData.summary || {},
      technology: scanData.technology || {},
      narrative: scanData.narrative || '',
      remediation_roadmap: this._buildRemediationRoadmap(scanData.vulnerabilities || []),
      statistics: this._buildStatistics(scanData)
    };

    return report;
  }

  /**
   * Generate HTML report from report data
   */
  generateHTML(report) {
    try {
      let template = fs.readFileSync(this.templatePath, 'utf8');

      // Replace placeholders
      template = template.replace(/{{REPORT_ID}}/g, report.id);
      template = template.replace(/{{GENERATED_AT}}/g, new Date(report.generated_at).toLocaleString());
      template = template.replace(/{{TARGET}}/g, this._escapeHtml(report.target));
      template = template.replace(/{{SCAN_TYPE}}/g, report.scan_type);
      template = template.replace(/{{RISK_RATING}}/g, report.risk_rating.level);
      template = template.replace(/{{RISK_SCORE}}/g, report.risk_rating.score);
      template = template.replace(/{{RISK_COLOR}}/g, report.risk_rating.color);
      template = template.replace(/{{EXECUTIVE_SUMMARY}}/g, report.executive_summary);
      template = template.replace(/{{TOTAL_VULNS}}/g, report.statistics.total);
      template = template.replace(/{{CRITICAL_COUNT}}/g, report.statistics.critical);
      template = template.replace(/{{HIGH_COUNT}}/g, report.statistics.high);
      template = template.replace(/{{MEDIUM_COUNT}}/g, report.statistics.medium);
      template = template.replace(/{{LOW_COUNT}}/g, report.statistics.low);
      template = template.replace(/{{INFO_COUNT}}/g, report.statistics.info);
      template = template.replace(/{{CONSENSUS_COUNT}}/g, report.statistics.consensus);
      template = template.replace(/{{MODELS_USED}}/g, (report.model_summary.models_used || []).join(', ') || 'N/A');

      // Build vulnerability cards HTML
      const vulnCardsHtml = (report.vulnerabilities || []).map(v => this._buildVulnCard(v)).join('\n');
      template = template.replace(/{{VULNERABILITY_CARDS}}/g, vulnCardsHtml);

      // Build deep findings HTML
      const deepFindingsHtml = (report.deep_findings || []).map(f => this._buildDeepFindingCard(f)).join('\n');
      template = template.replace(/{{DEEP_FINDINGS}}/g, deepFindingsHtml || '<p class="no-findings">No additional deep findings from AI analysis.</p>');

      // Build remediation roadmap
      const roadmapHtml = report.remediation_roadmap.map(item => this._buildRoadmapItem(item)).join('\n');
      template = template.replace(/{{REMEDIATION_ROADMAP}}/g, roadmapHtml);

      // Narrative
      template = template.replace(/{{NARRATIVE}}/g, report.narrative ?
        `<div class="narrative">${this._markdownToHtml(report.narrative)}</div>` :
        '<p class="no-narrative">AI narrative not available.</p>');

      // Technology stack
      const techHtml = this._buildTechHtml(report.technology);
      template = template.replace(/{{TECHNOLOGY_STACK}}/g, techHtml);

      return template;
    } catch (error) {
      console.error('Error generating HTML report:', error);
      // Return a minimal report if template fails
      return this._generateFallbackHTML(report);
    }
  }

  /**
   * Save report to file
   */
  saveReport(report, format = 'both') {
    const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
    const baseName = `security-report-${timestamp}`;
    const saved = {};

    if (format === 'json' || format === 'both') {
      const jsonPath = path.join(this.outputDir, `${baseName}.json`);
      fs.writeFileSync(jsonPath, JSON.stringify(report, null, 2));
      saved.json = jsonPath;
    }

    if (format === 'html' || format === 'both') {
      const htmlContent = this.generateHTML(report);
      const htmlPath = path.join(this.outputDir, `${baseName}.html`);
      fs.writeFileSync(htmlPath, htmlContent);
      saved.html = htmlPath;
    }

    return saved;
  }

  /** Build executive summary */
  _buildExecutiveSummary(scanData) {
    const vulns = scanData.vulnerabilities || [];
    const critical = vulns.filter(v => v.severity === 'critical').length;
    const high = vulns.filter(v => v.severity === 'high').length;
    const total = vulns.length;
    const consensus = vulns.filter(v => v.consensus).length;

    let summary = `Security assessment of "${scanData.target || 'provided code'}" identified ${total} potential security finding(s). `;

    if (critical > 0) {
      summary += `⚠️ ${critical} CRITICAL severity issue(s) require immediate attention. `;
    }
    if (high > 0) {
      summary += `${high} HIGH severity issue(s) should be addressed urgently. `;
    }
    if (consensus > 0) {
      summary += `${consensus} finding(s) were confirmed by multiple AI models (high confidence). `;
    }
    if (total === 0) {
      summary = `Security assessment of "${scanData.target || 'provided code'}" did not identify critical vulnerabilities through automated scanning. Manual review is still recommended.`;
    }

    return summary;
  }

  /** Calculate risk rating */
  _calculateRiskRating(scanData) {
    const score = scanData.summary?.risk_score || 0;

    if (score >= 75) return { level: 'CRITICAL', score, color: '#ff1744' };
    if (score >= 50) return { level: 'HIGH', score, color: '#ff6d00' };
    if (score >= 25) return { level: 'MEDIUM', score, color: '#ffd600' };
    if (score >= 10) return { level: 'LOW', score, color: '#00e5ff' };
    return { level: 'MINIMAL', score, color: '#00e676' };
  }

  /** Build remediation roadmap */
  _buildRemediationRoadmap(vulnerabilities) {
    const roadmap = [];
    const grouped = {};

    for (const v of vulnerabilities) {
      const priority = v.severity === 'critical' ? 'Immediate' :
        v.severity === 'high' ? 'Short-term' :
          v.severity === 'medium' ? 'Medium-term' : 'Long-term';

      if (!grouped[priority]) grouped[priority] = [];
      grouped[priority].push({
        title: v.title,
        remediation: v.remediation,
        severity: v.severity,
        id: v.id
      });
    }

    for (const [priority, items] of Object.entries(grouped)) {
      roadmap.push({ priority, items, count: items.length });
    }

    return roadmap;
  }

  /** Build statistics */
  _buildStatistics(scanData) {
    const vulns = scanData.vulnerabilities || [];
    return {
      total: vulns.length,
      critical: vulns.filter(v => v.severity === 'critical').length,
      high: vulns.filter(v => v.severity === 'high').length,
      medium: vulns.filter(v => v.severity === 'medium').length,
      low: vulns.filter(v => v.severity === 'low').length,
      info: vulns.filter(v => v.severity === 'info').length,
      consensus: vulns.filter(v => v.consensus).length,
      known: vulns.filter(v => v.type === 'known').length,
      unknown: vulns.filter(v => v.type === 'unknown' || v.type === 'logic_flaw').length
    };
  }

  /** Build a vulnerability card for HTML report */
  _buildVulnCard(vuln) {
    const severityColors = {
      critical: '#ff1744', high: '#ff6d00', medium: '#ffd600', low: '#00e5ff', info: '#90a4ae'
    };
    const color = severityColors[vuln.severity] || '#90a4ae';
    const consensusBadge = vuln.consensus ?
      '<span class="badge consensus">✓ Multi-Model Consensus</span>' : '';
    const typeBadge = vuln.type === 'unknown' || vuln.type === 'logic_flaw' ?
      '<span class="badge unknown">🔍 Novel/Logic Flaw</span>' : '';

    return `
    <div class="vuln-card" style="border-left: 4px solid ${color}">
      <div class="vuln-header">
        <span class="vuln-id">${vuln.id}</span>
        <span class="severity-badge" style="background: ${color}">${(vuln.severity || '').toUpperCase()}</span>
        ${consensusBadge}
        ${typeBadge}
      </div>
      <h3 class="vuln-title">${this._escapeHtml(vuln.title)}</h3>
      <div class="vuln-meta">
        <span>📂 ${this._escapeHtml(vuln.category || 'N/A')}</span>
        <span>📍 ${this._escapeHtml(vuln.location || 'N/A')}</span>
        ${vuln.cwe && vuln.cwe !== 'N/A' ? `<span>🔗 ${vuln.cwe}</span>` : ''}
        <span>🤖 ${(vuln.detected_by || []).join(', ') || 'Pattern Match'}</span>
      </div>
      <div class="vuln-section">
        <h4>Description</h4>
        <p>${this._escapeHtml(vuln.description)}</p>
      </div>
      ${vuln.impact ? `<div class="vuln-section"><h4>Impact</h4><p>${this._escapeHtml(vuln.impact)}</p></div>` : ''}
      ${vuln.proof_of_concept ? `<div class="vuln-section"><h4>Proof of Concept</h4><pre>${this._escapeHtml(vuln.proof_of_concept)}</pre></div>` : ''}
      <div class="vuln-section remediation">
        <h4>✅ Remediation</h4>
        <p>${this._escapeHtml(vuln.remediation)}</p>
      </div>
    </div>`;
  }

  /** Build a deep finding card */
  _buildDeepFindingCard(finding) {
    return `
    <div class="vuln-card deep-finding">
      <div class="vuln-header">
        <span class="vuln-id">${finding.id || 'DEEP'}</span>
        <span class="severity-badge" style="background: #b388ff">${(finding.severity || 'info').toUpperCase()}</span>
        <span class="badge deep">🧠 AI Deep Analysis</span>
      </div>
      <h3 class="vuln-title">${this._escapeHtml(finding.title || 'Deep Finding')}</h3>
      <div class="vuln-section">
        <h4>Description</h4>
        <p>${this._escapeHtml(finding.description || '')}</p>
      </div>
      ${finding.attack_scenario ? `<div class="vuln-section"><h4>Attack Scenario</h4><p>${this._escapeHtml(finding.attack_scenario)}</p></div>` : ''}
      ${finding.remediation ? `<div class="vuln-section remediation"><h4>✅ Remediation</h4><p>${this._escapeHtml(finding.remediation)}</p></div>` : ''}
    </div>`;
  }

  /** Build roadmap item HTML */
  _buildRoadmapItem(item) {
    const priorityColors = {
      'Immediate': '#ff1744', 'Short-term': '#ff6d00',
      'Medium-term': '#ffd600', 'Long-term': '#00e5ff'
    };
    return `
    <div class="roadmap-item">
      <div class="roadmap-header">
        <span class="priority-badge" style="background: ${priorityColors[item.priority] || '#90a4ae'}">${item.priority}</span>
        <span class="item-count">${item.count} item(s)</span>
      </div>
      <ul>
        ${item.items.map(i => `<li><strong>${this._escapeHtml(i.title)}</strong>: ${this._escapeHtml(i.remediation || 'See details above.')}</li>`).join('\n')}
      </ul>
    </div>`;
  }

  /** Build technology stack HTML */
  _buildTechHtml(tech) {
    if (!tech || Object.keys(tech).length === 0) return '<p>No technology detected.</p>';

    let html = '<div class="tech-grid">';
    for (const [category, items] of Object.entries(tech)) {
      if (Array.isArray(items) && items.length > 0) {
        html += `<div class="tech-category"><h4>${category}</h4>`;
        html += items.map(i => `<span class="tech-tag">${this._escapeHtml(i)}</span>`).join(' ');
        html += '</div>';
      }
    }
    html += '</div>';
    return html;
  }

  /** Simple markdown to HTML conversion */
  _markdownToHtml(md) {
    return md
      .replace(/^### (.+)$/gm, '<h3>$1</h3>')
      .replace(/^## (.+)$/gm, '<h2>$1</h2>')
      .replace(/^# (.+)$/gm, '<h1>$1</h1>')
      .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
      .replace(/\*(.+?)\*/g, '<em>$1</em>')
      .replace(/^- (.+)$/gm, '<li>$1</li>')
      .replace(/(<li>.*<\/li>\n?)+/g, '<ul>$&</ul>')
      .replace(/\n\n/g, '</p><p>')
      .replace(/^(?!<[hul])/gm, '<p>')
      .replace(/(?<![>])$/gm, '</p>');
  }

  /** Escape HTML */
  _escapeHtml(str) {
    if (!str) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  /** Fallback HTML if template fails */
  _generateFallbackHTML(report) {
    return `<!DOCTYPE html>
<html><head><title>Security Report ${report.id}</title>
<style>body{font-family:sans-serif;background:#1a1a2e;color:#e0e0e0;padding:2rem}
.card{background:#16213e;border-radius:8px;padding:1rem;margin:1rem 0}</style></head>
<body><h1>🛡️ Security Report</h1><p>ID: ${report.id}</p><p>Target: ${this._escapeHtml(report.target)}</p>
<p>Risk: ${report.risk_rating.level} (${report.risk_rating.score}/100)</p>
<h2>Findings (${report.vulnerabilities.length})</h2>
${report.vulnerabilities.map(v => `<div class="card"><h3>${this._escapeHtml(v.title)}</h3>
<p>Severity: ${v.severity} | ${this._escapeHtml(v.description)}</p></div>`).join('')}
</body></html>`;
  }
}

module.exports = ReportGenerator;
