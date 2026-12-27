/**
 * AI Security Auditor — Express API Server
 * Provides REST endpoints for website scanning, code analysis,
 * and report generation using multi-model AI.
 */

const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const path = require('path');
const config = require('./config');

const WebScanner = require('./scanners/web-scanner');
const CodeScanner = require('./scanners/code-scanner');
const MultiModelOrchestrator = require('./ai/multi-model');
const ReportGenerator = require('./reports/generator');

const app = express();

// ==========================================
// MIDDLEWARE
// ==========================================
app.use(cors());
app.use(helmet({
  contentSecurityPolicy: false, // Allow inline scripts in our dashboard
  crossOriginEmbedderPolicy: false
}));
app.use(express.json({ limit: '5mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// ==========================================
// ROUTE: Scan Website URL
// ==========================================
app.post('/api/scan/url', async (req, res) => {
  try {
    const { url, nvidia_api_key, gemini_api_key, nvidia_model, gemini_model } = req.body;

    if (!url) {
      return res.status(400).json({ error: 'URL is required' });
    }

    console.log(`\n${'='.repeat(60)}`);
    console.log(`🌐 Starting URL scan: ${url}`);
    console.log(`${'='.repeat(60)}`);

    // Phase 1: Active penetration testing
    console.log('📡 Phase 1: Running active penetration testing (XSS, SQLi, crawling, etc.)...');
    const PentestEngine = require('./scanners/pentest-engine');
    const pentestEngine = new PentestEngine();
    const engineResults = await pentestEngine.run(url, (msg) => {
      console.log(`  → ${msg}`);
    });

    const scanResults = {
      findings: engineResults.allFindings,
      technology: engineResults.attackSurface.technology || {}
    };

    console.log(`  ✓ Found ${scanResults.findings.length} automated/active findings`);

    // Phase 2: AI deep analysis
    let aiResults = { vulnerabilities: [], deep_findings: [], summary: {} };
    const orchestrator = new MultiModelOrchestrator(nvidia_api_key, gemini_api_key);

    if (nvidia_model) orchestrator.nvidia.model = nvidia_model;
    if (gemini_model) orchestrator.gemini.model = gemini_model;

    const providers = orchestrator.getAvailableProviders();

    if (providers.length > 0) {
      console.log(`🧠 Phase 2: AI analysis with [${providers.join(', ')}]...`);
      try {
        aiResults = await orchestrator.analyzeWebFindings(scanResults, (msg) => {
          console.log(`  → ${msg}`);
        });
        console.log(`  ✓ AI found ${aiResults.vulnerabilities?.length || 0} additional findings`);
      } catch (aiError) {
        console.error(`  ⚠️ AI analysis error: ${aiError.message}`);
      }
    } else {
      console.log('⚠️ No AI providers configured — returning automated results only');
    }

    // Phase 3: Merge results
    console.log('📊 Phase 3: Merging results and generating report...');

    // Combine automated findings with AI findings
    const allVulnerabilities = [
      ...scanResults.findings.map((f, i) => ({
        id: `AUTO-${String(i + 1).padStart(3, '0')}`,
        ...f,
        type: 'known',
        detected_by: ['scanner'],
        confidence: 'high',
        consensus: false
      })),
      ...(aiResults.vulnerabilities || [])
    ];

    // Generate report narrative
    let narrative = '';
    if (providers.length > 0 && allVulnerabilities.length > 0) {
      try {
        console.log('📝 Generating AI narrative...');
        narrative = await orchestrator.generateReportNarrative({
          target: url,
          vulnerabilities: allVulnerabilities.slice(0, 15), // Limit for token budget
          technology: scanResults.technology,
          scan_type: 'website'
        });
      } catch (e) {
        console.error(`  ⚠️ Narrative generation error: ${e.message}`);
      }
    }

    // Build final report
    const reportGenerator = new ReportGenerator();
    const reportData = {
      target: url,
      scan_type: 'url',
      vulnerabilities: allVulnerabilities,
      deep_findings: aiResults.deep_findings || [],
      summary: {
        ...aiResults.summary,
        risk_score: aiResults.summary?.risk_score || calculateBasicRiskScore(allVulnerabilities),
        models_used: providers
      },
      technology: scanResults.technology,
      narrative
    };

    const report = reportGenerator.generate(reportData);
    const reportHtml = reportGenerator.generateHTML(report);

    console.log(`✅ Scan complete! ${allVulnerabilities.length} total findings.`);
    console.log(`${'='.repeat(60)}\n`);

    res.json({ report, reportHtml });

  } catch (error) {
    console.error('❌ Scan error:', error);
    res.status(500).json({ error: error.message });
  }
});

// ==========================================
// ROUTE: Scan Source Code
// ==========================================
app.post('/api/scan/code', async (req, res) => {
  try {
    const { code, language, nvidia_api_key, gemini_api_key, nvidia_model, gemini_model } = req.body;

    if (!code) {
      return res.status(400).json({ error: 'Code is required' });
    }

    console.log(`\n${'='.repeat(60)}`);
    console.log(`💻 Starting code analysis (${code.length} characters)`);
    console.log(`${'='.repeat(60)}`);

    // Phase 1: Pattern-based static analysis
    console.log('🔍 Phase 1: Running pattern-based static analysis...');
    const codeScanner = new CodeScanner();
    const patternResults = codeScanner.analyze(code, language);
    console.log(`  ✓ Found ${patternResults.findings.length} pattern-based findings`);
    console.log(`  📋 Code metadata: ${JSON.stringify(patternResults.metadata)}`);

    // Phase 2: Multi-model AI analysis (for UNKNOWN vulnerabilities & logic flaws)
    let aiResults = { vulnerabilities: [], summary: {} };
    const orchestrator = new MultiModelOrchestrator(nvidia_api_key, gemini_api_key);

    if (nvidia_model) orchestrator.nvidia.model = nvidia_model;
    if (gemini_model) orchestrator.gemini.model = gemini_model;

    const providers = orchestrator.getAvailableProviders();

    if (providers.length > 0) {
      console.log(`🧠 Phase 2: AI deep analysis with [${providers.join(', ')}]...`);
      console.log('  🔍 Searching for unknown vulnerabilities, logic flaws, and loopholes...');
      try {
        aiResults = await orchestrator.analyzeCode(code, language || 'auto', (msg) => {
          console.log(`  → ${msg}`);
        });
        console.log(`  ✓ AI found ${aiResults.vulnerabilities?.length || 0} findings (including novel/unknown)`);
      } catch (aiError) {
        console.error(`  ⚠️ AI analysis error: ${aiError.message}`);
      }
    } else {
      console.log('⚠️ No AI providers configured — returning pattern-based results only');
    }

    // Phase 3: Merge
    console.log('📊 Phase 3: Merging results...');

    const allVulnerabilities = [
      ...patternResults.findings.map(f => ({
        ...f,
        detected_by: ['scanner'],
        consensus: false
      })),
      ...(aiResults.vulnerabilities || [])
    ];

    // Deduplicate by title similarity
    const deduped = deduplicateFindings(allVulnerabilities);

    // Generate narrative
    let narrative = '';
    if (providers.length > 0 && deduped.length > 0) {
      try {
        console.log('📝 Generating AI narrative...');
        narrative = await orchestrator.generateReportNarrative({
          target: 'Code Analysis',
          vulnerabilities: deduped.slice(0, 15),
          scan_type: 'code',
          language: patternResults.language,
          metadata: patternResults.metadata
        });
      } catch (e) {
        console.error(`  ⚠️ Narrative error: ${e.message}`);
      }
    }

    // Build report
    const reportGenerator = new ReportGenerator();
    const reportData = {
      target: `Code Analysis (${patternResults.language}, ${patternResults.lines} lines)`,
      scan_type: 'code',
      vulnerabilities: deduped,
      deep_findings: aiResults.deep_findings || [],
      summary: {
        ...aiResults.summary,
        risk_score: aiResults.summary?.risk_score || calculateBasicRiskScore(deduped),
        models_used: providers,
        code_metadata: patternResults.metadata
      },
      narrative
    };

    const report = reportGenerator.generate(reportData);
    const reportHtml = reportGenerator.generateHTML(report);

    console.log(`✅ Analysis complete! ${deduped.length} total findings.`);
    console.log(`${'='.repeat(60)}\n`);

    res.json({ report, reportHtml });

  } catch (error) {
    console.error('❌ Code analysis error:', error);
    res.status(500).json({ error: error.message });
  }
});

// ==========================================
// ROUTE: Export Report
// ==========================================
app.post('/api/reports/export', async (req, res) => {
  try {
    const { report, format } = req.body;
    if (!report) return res.status(400).json({ error: 'Report data required' });

    const reportGenerator = new ReportGenerator();
    const paths = reportGenerator.saveReport(report, format || 'both');

    res.json({ success: true, paths });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// ==========================================
// ROUTE: API Status
// ==========================================
app.get('/api/status', (req, res) => {
  res.json({
    status: 'running',
    version: '1.0.0',
    timestamp: new Date().toISOString()
  });
});

// ==========================================
// HELPER FUNCTIONS
// ==========================================

/** Calculate a basic risk score from findings */
function calculateBasicRiskScore(vulnerabilities) {
  if (!vulnerabilities || vulnerabilities.length === 0) return 0;
  const weights = { critical: 25, high: 15, medium: 8, low: 3, info: 1 };
  let score = 0;
  for (const v of vulnerabilities) {
    score += weights[v.severity] || 1;
  }
  return Math.min(100, score);
}

/** Deduplicate findings by title similarity */
function deduplicateFindings(findings) {
  const seen = new Map();

  for (const finding of findings) {
    const key = (finding.title || '').toLowerCase().replace(/[^a-z0-9]/g, '').substring(0, 40);
    const cweKey = (finding.cwe || '').toLowerCase();

    const lookupKey = cweKey && cweKey !== 'n/a' ? `cwe:${cweKey}` : `title:${key}`;

    if (seen.has(lookupKey)) {
      // Merge: keep the more detailed one, mark as consensus
      const existing = seen.get(lookupKey);
      if ((finding.description || '').length > (existing.description || '').length) {
        finding.consensus = true;
        finding.detected_by = [...new Set([...(existing.detected_by || []), ...(finding.detected_by || [])])];
        seen.set(lookupKey, finding);
      } else {
        existing.consensus = true;
        existing.detected_by = [...new Set([...(existing.detected_by || []), ...(finding.detected_by || [])])];
      }
    } else {
      seen.set(lookupKey, finding);
    }
  }

  // Re-index
  const results = [...seen.values()];
  results.forEach((v, i) => {
    v.id = `VULN-${String(i + 1).padStart(3, '0')}`;
  });

  return results;
}

// ==========================================
// START SERVER
// ==========================================
const PORT = config.server.port;
app.listen(PORT, () => {
  console.log(`
  ╔══════════════════════════════════════════════════════════╗
  ║                                                          ║
  ║   🛡️  AI Security Auditor — v1.0                        ║
  ║   Bug Bounty Intelligence Platform                       ║
  ║                                                          ║
  ║   Dashboard:  http://localhost:${PORT}                      ║
  ║   API:        http://localhost:${PORT}/api                  ║
  ║                                                          ║
  ║   Configure your API keys in the Settings panel          ║
  ║   or via .env file.                                      ║
  ║                                                          ║
  ╚══════════════════════════════════════════════════════════╝
  `);
});
