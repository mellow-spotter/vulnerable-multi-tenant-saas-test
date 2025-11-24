/**
 * Security Analysis API Routes (Bedrock-powered)
 * 
 * Endpoints:
 * - GET  /api/security/config          - Get Bedrock configuration
 * - POST /api/security/analyze-code    - Analyze code for vulnerabilities
 * - POST /api/security/analyze-auth    - Analyze authentication flow
 * - POST /api/security/analyze-tenant  - Analyze tenant isolation
 * - POST /api/security/generate-poc    - Generate exploit PoC
 */

const express = require('express');
const router = express.Router();
const securityAnalyzer = require('../utils/securityAnalyzer');

/**
 * GET /api/security/config
 * Returns Bedrock configuration and status
 */
router.get('/config', async (req, res) => {
  try {
    const config = securityAnalyzer.getConfig();
    res.json({
      success: true,
      config: config,
      message: config.enabled 
        ? "AWS Bedrock security analysis is active" 
        : "AWS Bedrock not configured - set AWS credentials to enable"
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * POST /api/security/analyze-code
 * Analyze code for security vulnerabilities using Bedrock
 * 
 * Body:
 * {
 *   "code": "const user = db.query('SELECT * FROM users WHERE id = ' + userId);",
 *   "context": {
 *     "file": "src/models/user.js",
 *     "description": "User data retrieval"
 *   }
 * }
 */
router.post('/analyze-code', async (req, res) => {
  try {
    const { code, context } = req.body;
    
    if (!code) {
      return res.status(400).json({
        success: false,
        error: "Missing 'code' field in request body"
      });
    }

    const analysis = await securityAnalyzer.analyzeCode(code, context || {});
    
    res.json({
      success: true,
      analysis: analysis,
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * POST /api/security/analyze-auth
 * Analyze authentication flow for bypass vulnerabilities
 * 
 * Body:
 * {
 *   "code": "if (req.headers['x-org-id']) { orgId = req.headers['x-org-id']; }",
 *   "userRole": "admin"
 * }
 */
router.post('/analyze-auth', async (req, res) => {
  try {
    const { code, userRole } = req.body;
    
    if (!code) {
      return res.status(400).json({
        success: false,
        error: "Missing 'code' field in request body"
      });
    }

    const analysis = await securityAnalyzer.analyzeAuthFlow(code, userRole);
    
    res.json({
      success: true,
      analysis: analysis,
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * POST /api/security/analyze-tenant
 * Analyze multi-tenancy isolation issues
 * 
 * Body:
 * {
 *   "code": "SELECT * FROM documents WHERE user_id = ?",
 *   "tenantId": "org-123"
 * }
 */
router.post('/analyze-tenant', async (req, res) => {
  try {
    const { code, tenantId } = req.body;
    
    if (!code) {
      return res.status(400).json({
        success: false,
        error: "Missing 'code' field in request body"
      });
    }

    const analysis = await securityAnalyzer.analyzeTenantIsolation(code, tenantId);
    
    res.json({
      success: true,
      analysis: analysis,
      tenantId: tenantId,
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * POST /api/security/generate-poc
 * Generate exploit proof-of-concept using Bedrock
 * 
 * Body:
 * {
 *   "vulnerability": {
 *     "type": "SQL Injection",
 *     "severity": "HIGH",
 *     "description": "Unsanitized user input in SQL query",
 *     "cwe": "CWE-89"
 *   }
 * }
 */
router.post('/generate-poc', async (req, res) => {
  try {
    const { vulnerability } = req.body;
    
    if (!vulnerability) {
      return res.status(400).json({
        success: false,
        error: "Missing 'vulnerability' object in request body"
      });
    }

    const poc = await securityAnalyzer.generateExploitPoC(vulnerability);
    
    res.json({
      success: true,
      poc: poc,
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * GET /api/security/self-scan
 * Perform self-analysis of the application's own code
 * (demonstrates vulnerable patterns that Spotter-SAST should detect)
 */
router.get('/self-scan', async (req, res) => {
  try {
    const vulnerableCode = `
// Example 1: SQL Injection (CWE-89)
app.get('/api/users/:id', (req, res) => {
  const userId = req.params.id;
  const query = 'SELECT * FROM users WHERE id = ' + userId;  // VULNERABLE!
  db.query(query, (err, results) => {
    res.json(results);
  });
});

// Example 2: Multi-Tenancy Bypass (CWE-639)
app.get('/api/documents', auth, (req, res) => {
  const orgId = req.headers['x-org-id'];  // Client-controlled!
  const docs = await Document.find({ organization_id: orgId });
  res.json(docs);
});

// Example 3: IDOR (CWE-639)
app.delete('/api/documents/:id', auth, (req, res) => {
  const docId = req.params.id;
  // Missing authorization check - any authenticated user can delete any document!
  await Document.deleteOne({ _id: docId });
  res.json({ success: true });
});
    `.trim();

    const analysis = await securityAnalyzer.analyzeCode(vulnerableCode, {
      description: "Self-scan of Multi-Tenant SaaS application",
      file: "src/app.js"
    });
    
    res.json({
      success: true,
      message: "Self-analysis complete using AWS Bedrock",
      analysis: analysis,
      note: "These are INTENTIONAL vulnerabilities for testing Spotter-SAST detection",
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      error: error.message
    });
  }
});

module.exports = router;

