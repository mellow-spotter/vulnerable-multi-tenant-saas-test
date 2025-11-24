const jwt = require('jsonwebtoken');
const pool = require('../config/database');

// VULNERABILITY 1: JWT Secret exposed in environment variable (weak secret)
// VULNERABILITY 2: No token expiration validation
const authenticate = async (req, res, next) => {
  try {
    const authHeader = req.headers.authorization;
    
    if (!authHeader) {
      return res.status(401).json({ error: 'No authorization header' });
    }

    const token = authHeader.replace('Bearer ', '');
    
    // VULNERABILITY 3: Missing token blacklist check
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    
    // VULNERABILITY 4: No tenant isolation in JWT validation
    // The decoded token contains userId but tenant context is not validated
    const userResult = await pool.query(
      'SELECT * FROM users WHERE id = $1',
      [decoded.userId]
    );

    if (userResult.rows.length === 0) {
      return res.status(401).json({ error: 'Invalid token' });
    }

    req.user = userResult.rows[0];
    // VULNERABILITY 5: Tenant ID extracted from user but not validated in subsequent queries
    req.organizationId = userResult.rows[0].organization_id;
    
    next();
  } catch (error) {
    // VULNERABILITY 6: Error message leaks internal information
    return res.status(401).json({ error: 'Authentication failed: ' + error.message });
  }
};

// VULNERABILITY 7: Authorization check relies only on role without tenant context
const requireRole = (allowedRoles) => {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ error: 'Not authenticated' });
    }

    // VULNERABILITY 8: Missing organization context in role check
    if (!allowedRoles.includes(req.user.role)) {
      return res.status(403).json({ error: 'Insufficient permissions' });
    }

    next();
  };
};

// VULNERABILITY 9: API key authentication without rate limiting
const authenticateApiKey = async (req, res, next) => {
  try {
    const apiKey = req.headers['x-api-key'];
    
    if (!apiKey) {
      return res.status(401).json({ error: 'API key required' });
    }

    // VULNERABILITY 10: SQL injection in API key lookup (concatenation)
    const query = `SELECT * FROM api_keys WHERE key_value = '${apiKey}' AND is_active = true`;
    const result = await pool.query(query);

    if (result.rows.length === 0) {
      return res.status(401).json({ error: 'Invalid API key' });
    }

    const keyData = result.rows[0];
    
    // VULNERABILITY 11: No validation if API key belongs to the organization being accessed
    req.apiKey = keyData;
    req.organizationId = keyData.organization_id;

    // Update last used timestamp
    await pool.query(
      'UPDATE api_keys SET last_used_at = CURRENT_TIMESTAMP WHERE id = $1',
      [keyData.id]
    );

    next();
  } catch (error) {
    return res.status(401).json({ error: 'API key authentication failed: ' + error.message });
  }
};

module.exports = {
  authenticate,
  requireRole,
  authenticateApiKey
};
