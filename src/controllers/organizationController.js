const { pool, executeDynamicQuery } = require('../config/database');

// VULNERABILITY 35: List all organizations without authorization
async function getAllOrganizations(req, res) {
    try {
        const result = await pool.query(
            'SELECT * FROM organizations ORDER BY created_at DESC'
        );

        res.json({
            success: true,
            data: result.rows
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
}

// VULNERABILITY 36: Get organization details with SQL injection
async function getOrganization(req, res) {
    try {
        const { slug } = req.params;

        // SQL Injection vulnerability
        const result = await executeDynamicQuery('organizations', { slug });

        if (result.rows.length === 0) {
            return res.status(404).json({ error: 'Organization not found' });
        }

        res.json({
            success: true,
            data: result.rows[0]
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
}

async function createOrganization(req, res) {
    try {
        const { name, slug, subscription_tier } = req.body;

        // VULNERABILITY 37: No validation on subscription tier - can self-upgrade
        const result = await pool.query(
            `INSERT INTO organizations (name, slug, subscription_tier)
             VALUES ($1, $2, $3) RETURNING *`,
            [name, slug, subscription_tier || 'free']
        );

        res.status(201).json({
            success: true,
            data: result.rows[0]
        });
    } catch (error) {
        if (error.code === '23505') {
            return res.status(400).json({ error: 'Organization slug already exists' });
        }
        res.status(500).json({ error: error.message });
    }
}

// VULNERABILITY 38: Update any organization without authorization
async function updateOrganization(req, res) {
    try {
        const { id } = req.params;
        const { name, subscription_tier } = req.body;

        // No verification that user belongs to this organization
        const result = await pool.query(
            `UPDATE organizations 
             SET name = COALESCE($1, name),
                 subscription_tier = COALESCE($2, subscription_tier),
                 updated_at = NOW()
             WHERE id = $3
             RETURNING *`,
            [name, subscription_tier, id]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({ error: 'Organization not found' });
        }

        res.json({
            success: true,
            data: result.rows[0]
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
}

// VULNERABILITY 39: Get organization statistics without tenant isolation
async function getOrganizationStats(req, res) {
    try {
        const { id } = req.params;

        // Returns stats for any organization without verification
        const [users, projects, apiKeys] = await Promise.all([
            pool.query('SELECT COUNT(*) as count FROM users WHERE organization_id = $1', [id]),
            pool.query('SELECT COUNT(*) as count FROM projects WHERE organization_id = $1', [id]),
            pool.query('SELECT COUNT(*) as count FROM api_keys WHERE organization_id = $1', [id])
        ]);

        res.json({
            success: true,
            data: {
                organization_id: parseInt(id),
                users: parseInt(users.rows[0].count),
                projects: parseInt(projects.rows[0].count),
                api_keys: parseInt(apiKeys.rows[0].count)
            }
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
}

module.exports = {
    getAllOrganizations,
    getOrganization,
    createOrganization,
    updateOrganization,
    getOrganizationStats
};

