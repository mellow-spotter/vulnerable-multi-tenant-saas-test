const express = require('express');
const pool = require('../config/database');
const { authenticate, requireRole } = require('../middleware/auth');

const router = express.Router();

// VULNERABILITY 22: Missing tenant isolation - Lists ALL projects across all organizations
router.get('/', authenticate, async (req, res) => {
  try {
    // CRITICAL: No organization_id filter!
    const result = await pool.query(
      'SELECT * FROM projects ORDER BY created_at DESC'
    );

    res.json({ projects: result.rows });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// VULNERABILITY 23: IDOR - Project ID checked without tenant context
router.get('/:id', authenticate, async (req, res) => {
  try {
    const { id } = req.params;

    // CRITICAL: Missing organization_id validation
    const result = await pool.query(
      'SELECT * FROM projects WHERE id = $1',
      [id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'Project not found' });
    }

    // User from any organization can access any project!
    res.json({ project: result.rows[0] });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// VULNERABILITY 24: SQL Injection in search functionality
router.get('/search/:query', authenticate, async (req, res) => {
  try {
    const { query } = req.params;

    // CRITICAL: SQL injection via string concatenation
    const sqlQuery = `SELECT * FROM projects WHERE name LIKE '%${query}%' OR description LIKE '%${query}%'`;
    const result = await pool.query(sqlQuery);

    res.json({ projects: result.rows });
  } catch (error) {
    res.status(500).json({ error: error.message, query: error.query });
  }
});

// Create project
router.post('/', authenticate, async (req, res) => {
  try {
    const { name, description, budget } = req.body;

    // VULNERABILITY 25: Mass assignment - organization_id can be overridden
    const organizationId = req.body.organizationId || req.organizationId;

    // VULNERABILITY 26: No authorization check - any authenticated user can create projects for any org
    const result = await pool.query(
      `INSERT INTO projects (organization_id, owner_id, name, description, budget, status)
       VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
      [organizationId, req.user.id, name, description, budget, 'active']
    );

    res.status(201).json({ project: result.rows[0] });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// VULNERABILITY 27: Update without tenant isolation or ownership check
router.put('/:id', authenticate, async (req, res) => {
  try {
    const { id } = req.params;
    const { name, description, budget, status } = req.body;

    // CRITICAL: Any authenticated user can update any project
    const result = await pool.query(
      `UPDATE projects 
       SET name = COALESCE($1, name),
           description = COALESCE($2, description),
           budget = COALESCE($3, budget),
           status = COALESCE($4, status)
       WHERE id = $5
       RETURNING *`,
      [name, description, budget, status, id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'Project not found' });
    }

    res.json({ project: result.rows[0] });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// VULNERABILITY 28: Delete without authorization check
router.delete('/:id', authenticate, async (req, res) => {
  try {
    const { id } = req.params;

    // CRITICAL: Any user can delete any project
    const result = await pool.query(
      'DELETE FROM projects WHERE id = $1 RETURNING *',
      [id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'Project not found' });
    }

    res.json({ message: 'Project deleted', project: result.rows[0] });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// VULNERABILITY 29: Statistics endpoint leaks cross-tenant data
router.get('/stats/summary', authenticate, async (req, res) => {
  try {
    // CRITICAL: Aggregates data across ALL organizations
    const result = await pool.query(`
      SELECT 
        COUNT(*) as total_projects,
        SUM(budget) as total_budget,
        AVG(budget) as avg_budget,
        COUNT(DISTINCT organization_id) as total_organizations
      FROM projects
    `);

    res.json({ stats: result.rows[0] });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

module.exports = router;

