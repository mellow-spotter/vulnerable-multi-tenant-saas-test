const express = require('express');
const pool = require('../config/database');
const { authenticate, authenticateApiKey } = require('../middleware/auth');
const { v4: uuidv4 } = require('uuid');

const router = express.Router();

// VULNERABILITY 30: List all API keys without tenant filtering
router.get('/', authenticate, async (req, res) => {
  try {
    // CRITICAL: Missing organization_id filter - lists ALL API keys
    const result = await pool.query(
      'SELECT * FROM api_keys ORDER BY created_at DESC'
    );

    // VULNERABILITY 31: API key values exposed in response
    res.json({ apiKeys: result.rows });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Create new API key
router.post('/', authenticate, async (req, res) => {
  try {
    const { keyName, permissions } = req.body;

    // VULNERABILITY 32: organizationId can be overridden via request body
    const organizationId = req.body.organizationId || req.organizationId;

    const keyValue = `sk_${organizationId.substring(0, 8)}_${uuidv4()}`;

    // VULNERABILITY 33: No permission validation - any user can create keys for any org
    const result = await pool.query(
      `INSERT INTO api_keys (organization_id, user_id, key_value, key_name, permissions, is_active)
       VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
      [organizationId, req.user.id, keyValue, keyName, permissions, true]
    );

    res.status(201).json({ apiKey: result.rows[0] });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// VULNERABILITY 34: Revoke API key without ownership validation
router.delete('/:id', authenticate, async (req, res) => {
  try {
    const { id } = req.params;

    // CRITICAL: Any user can revoke any API key
    const result = await pool.query(
      'UPDATE api_keys SET is_active = false WHERE id = $1 RETURNING *',
      [id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'API key not found' });
    }

    res.json({ message: 'API key revoked', apiKey: result.rows[0] });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Test API key endpoint (uses API key authentication)
router.get('/test', authenticateApiKey, async (req, res) => {
  try {
    // VULNERABILITY 35: Shared resource - API key can access data across tenants
    const projects = await pool.query(
      'SELECT * FROM projects LIMIT 10'
    );

    res.json({
      message: 'API key is valid',
      keyInfo: req.apiKey,
      sampleProjects: projects.rows // Returns projects from ALL organizations
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

module.exports = router;

