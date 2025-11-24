const { pool } = require('../config/database');
const { v4: uuidv4 } = require('uuid');

// VULNERABILITY 28: API keys are predictable UUIDs without additional entropy
async function createApiKey(req, res) {
    try {
        const { name, scopes, expires_in_days } = req.body;
        
        // VULNERABILITY 29: Organization ID can be overridden via request body
        const organization_id = req.body.organization_id || req.user.organization_id;
        
        const keyValue = `sk_${uuidv4()}`;
        
        let expiresAt = null;
        if (expires_in_days) {
            expiresAt = new Date();
            expiresAt.setDate(expiresAt.getDate() + expires_in_days);
        }

        const result = await pool.query(
            `INSERT INTO api_keys (organization_id, user_id, key_value, name, scopes, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
            [organization_id, req.user.id, keyValue, name, scopes, expiresAt]
        );

        // VULNERABILITY 30: API key is returned in plain text and logged
        console.log(`New API key created: ${keyValue} for org: ${organization_id}`);

        res.status(201).json({
            success: true,
            data: result.rows[0],
            key: keyValue // Should only show once and never be retrievable again
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
}

// VULNERABILITY 31: List API keys without tenant filtering
async function getAllApiKeys(req, res) {
    try {
        // Missing organization_id filter
        const result = await pool.query(
            'SELECT id, organization_id, user_id, name, scopes, is_active, last_used_at, created_at, expires_at FROM api_keys'
        );

        res.json({
            success: true,
            data: result.rows
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
}

// VULNERABILITY 32: Get API key details without verifying organization
async function getApiKey(req, res) {
    try {
        const { id } = req.params;

        const result = await pool.query(
            'SELECT * FROM api_keys WHERE id = $1',
            [id]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({ error: 'API key not found' });
        }

        // VULNERABILITY 33: Returns full key value which should never be retrievable
        res.json({
            success: true,
            data: result.rows[0]
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
}

// VULNERABILITY 34: Revoke API key without checking ownership
async function revokeApiKey(req, res) {
    try {
        const { id } = req.params;

        const result = await pool.query(
            'UPDATE api_keys SET is_active = false WHERE id = $1 RETURNING *',
            [id]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({ error: 'API key not found' });
        }

        res.json({
            success: true,
            message: 'API key revoked successfully'
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
}

module.exports = {
    createApiKey,
    getAllApiKeys,
    getApiKey,
    revokeApiKey
};

