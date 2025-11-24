const { pool, executeDynamicQuery } = require('../config/database');
const NodeCache = require('node-cache');

// VULNERABILITY 11: Shared cache without tenant isolation
const cache = new NodeCache({ stdTTL: 600 });

// VULNERABILITY 12: IDOR - Missing tenant isolation in query
async function getAllProjects(req, res) {
    try {
        const { search, owner_id } = req.query;
        
        // Missing organization_id filter - allows cross-tenant access
        let query = 'SELECT * FROM projects WHERE 1=1';
        const params = [];

        if (search) {
            // VULNERABILITY 13: SQL Injection via search parameter
            query += ` AND (name LIKE '%${search}%' OR description LIKE '%${search}%')`;
        }

        if (owner_id) {
            params.push(owner_id);
            query += ` AND owner_id = $${params.length}`;
        }

        const result = await pool.query(query, params);
        
        res.json({
            success: true,
            data: result.rows
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
}

// VULNERABILITY 14: IDOR - Direct access to project by ID without tenant check
async function getProject(req, res) {
    try {
        const { id } = req.params;
        
        // Check cache first
        const cacheKey = `project_${id}`;
        const cachedProject = cache.get(cacheKey);
        
        if (cachedProject) {
            return res.json({
                success: true,
                data: cachedProject,
                cached: true
            });
        }

        // Missing organization_id filter
        const result = await pool.query(
            'SELECT * FROM projects WHERE id = $1',
            [id]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({ error: 'Project not found' });
        }

        const project = result.rows[0];
        
        // VULNERABILITY 15: Cache poisoning - no tenant isolation in cache key
        cache.set(cacheKey, project);

        res.json({
            success: true,
            data: project
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
}

async function createProject(req, res) {
    try {
        const { name, description, is_private } = req.body;
        
        // VULNERABILITY 16: Mass assignment - organization_id can be overridden
        const organization_id = req.body.organization_id || req.user.organization_id;
        
        const result = await pool.query(
            `INSERT INTO projects (organization_id, name, description, owner_id, is_private) 
             VALUES ($1, $2, $3, $4, $5) RETURNING *`,
            [organization_id, name, description, req.user.id, is_private || true]
        );

        res.status(201).json({
            success: true,
            data: result.rows[0]
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
}

// VULNERABILITY 17: Update project without verifying ownership or tenant
async function updateProject(req, res) {
    try {
        const { id } = req.params;
        const { name, description, is_private, owner_id } = req.body;

        // No check if project belongs to user's organization
        const result = await pool.query(
            `UPDATE projects 
             SET name = COALESCE($1, name),
                 description = COALESCE($2, description),
                 is_private = COALESCE($3, is_private),
                 owner_id = COALESCE($4, owner_id),
                 updated_at = NOW()
             WHERE id = $5
             RETURNING *`,
            [name, description, is_private, owner_id, id]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({ error: 'Project not found' });
        }

        // Invalidate cache
        cache.del(`project_${id}`);

        res.json({
            success: true,
            data: result.rows[0]
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
}

// VULNERABILITY 18: Delete project without tenant verification
async function deleteProject(req, res) {
    try {
        const { id } = req.params;

        const result = await pool.query(
            'DELETE FROM projects WHERE id = $1 RETURNING *',
            [id]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({ error: 'Project not found' });
        }

        cache.del(`project_${id}`);

        res.json({
            success: true,
            message: 'Project deleted successfully'
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
}

module.exports = {
    getAllProjects,
    getProject,
    createProject,
    updateProject,
    deleteProject
};

