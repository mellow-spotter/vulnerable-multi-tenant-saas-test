const express = require('express');
const pool = require('../config/database');
const { authenticate, requireRole } = require('../middleware/auth');

const router = express.Router();

// VULNERABILITY 36: List all organizations - information disclosure
router.get('/', authenticate, async (req, res) => {
  try {
    // CRITICAL: Any authenticated user can list ALL organizations
    const result = await pool.query(
      'SELECT * FROM organizations ORDER BY created_at DESC'
    );

    res.json({ organizations: result.rows });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// VULNERABILITY 37: IDOR - Access any organization's details
router.get('/:id', authenticate, async (req, res) => {
  try {
    const { id } = req.params;

    // CRITICAL: No tenant isolation check
    const result = await pool.query(
      'SELECT * FROM organizations WHERE id = $1',
      [id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'Organization not found' });
    }

    res.json({ organization: result.rows[0] });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// VULNERABILITY 38: List users of any organization
router.get('/:id/users', authenticate, async (req, res) => {
  try {
    const { id } = req.params;

    // CRITICAL: Any user can list users from any organization
    const result = await pool.query(
      'SELECT id, email, role, full_name, is_active, created_at FROM users WHERE organization_id = $1',
      [id]
    );

    res.json({ users: result.rows });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// VULNERABILITY 39: Update organization settings without authorization
router.put('/:id', authenticate, async (req, res) => {
  try {
    const { id } = req.params;
    const { name, subscriptionTier, isActive } = req.body;

    // CRITICAL: Any authenticated user can modify any organization
    // No admin role check, no tenant ownership validation
    const result = await pool.query(
      `UPDATE organizations 
       SET name = COALESCE($1, name),
           subscription_tier = COALESCE($2, subscription_tier),
           is_active = COALESCE($3, is_active)
       WHERE id = $4
       RETURNING *`,
      [name, subscriptionTier, isActive, id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'Organization not found' });
    }

    res.json({ organization: result.rows[0] });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// VULNERABILITY 40: Admin endpoint with weak role check
router.post('/:id/upgrade', authenticate, requireRole(['admin']), async (req, res) => {
  try {
    const { id } = req.params;
    const { subscriptionTier } = req.body;

    // VULNERABILITY: Admin from Organization A can upgrade Organization B
    // No check if req.user belongs to the organization being upgraded
    const result = await pool.query(
      'UPDATE organizations SET subscription_tier = $1 WHERE id = $2 RETURNING *',
      [subscriptionTier, id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'Organization not found' });
    }

    res.json({ 
      message: 'Organization upgraded',
      organization: result.rows[0] 
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

module.exports = router;

