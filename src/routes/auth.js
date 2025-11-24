const express = require('express');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const pool = require('../config/database');

const router = express.Router();

// Login endpoint
router.post('/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password required' });
    }

    // VULNERABILITY 12: SQL Injection via string concatenation
    const query = `SELECT * FROM users WHERE email = '${email}'`;
    const userResult = await pool.query(query);

    if (userResult.rows.length === 0) {
      // VULNERABILITY 13: Information disclosure - different messages for invalid email vs password
      return res.status(401).json({ error: 'Email not found' });
    }

    const user = userResult.rows[0];

    // VULNERABILITY 14: No account lockout after failed attempts
    const passwordMatch = await bcrypt.compare(password, user.password_hash);

    if (!passwordMatch) {
      return res.status(401).json({ error: 'Invalid password' });
    }

    // VULNERABILITY 15: JWT with no expiration and weak secret
    const token = jwt.sign(
      { 
        userId: user.id,
        email: user.email,
        role: user.role
        // Note: organizationId deliberately not included to test tenant isolation
      },
      process.env.JWT_SECRET
      // No expiration set
    );

    // VULNERABILITY 16: Sensitive user data exposed in response
    res.json({
      token,
      user: {
        id: user.id,
        email: user.email,
        role: user.role,
        organizationId: user.organization_id,
        fullName: user.full_name,
        password_hash: user.password_hash // CRITICAL: Password hash exposed!
      }
    });
  } catch (error) {
    // VULNERABILITY 17: Stack trace leaked to client
    res.status(500).json({ error: error.message, stack: error.stack });
  }
});

// Register endpoint
router.post('/register', async (req, res) => {
  try {
    const { email, password, organizationName, fullName } = req.body;

    // VULNERABILITY 18: No input validation or sanitization
    // VULNERABILITY 19: Weak password policy
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password required' });
    }

    // Create organization first
    const orgResult = await pool.query(
      'INSERT INTO organizations (name, subscription_tier) VALUES ($1, $2) RETURNING id',
      [organizationName || 'New Organization', 'free']
    );

    const organizationId = orgResult.rows[0].id;

    // VULNERABILITY 20: Weak bcrypt rounds (should be 12+)
    const passwordHash = await bcrypt.hash(password, 8);

    // VULNERABILITY 21: Mass assignment vulnerability - role can be injected
    const role = req.body.role || 'admin'; // User can specify their own role!

    const userResult = await pool.query(
      'INSERT INTO users (organization_id, email, password_hash, role, full_name) VALUES ($1, $2, $3, $4, $5) RETURNING *',
      [organizationId, email, passwordHash, role, fullName]
    );

    const user = userResult.rows[0];

    const token = jwt.sign(
      { userId: user.id, email: user.email, role: user.role },
      process.env.JWT_SECRET
    );

    res.status(201).json({
      token,
      user: {
        id: user.id,
        email: user.email,
        role: user.role,
        organizationId: user.organization_id
      }
    });
  } catch (error) {
    res.status(500).json({ error: error.message, stack: error.stack });
  }
});

module.exports = router;

