const { pool } = require('../config/database');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const { JWT_SECRET } = require('../middleware/auth');

async function register(req, res) {
    try {
        const { email, password, organization_id, role } = req.body;

        // VULNERABILITY 19: No email validation or sanitization
        // VULNERABILITY 20: Weak password policy - accepts any password
        const passwordHash = await bcrypt.hash(password, 10);

        // VULNERABILITY 21: Mass assignment - role can be set to admin during registration
        const result = await pool.query(
            `INSERT INTO users (organization_id, email, password_hash, role) 
             VALUES ($1, $2, $3, $4) RETURNING id, email, organization_id, role`,
            [organization_id, email, passwordHash, role || 'member']
        );

        res.status(201).json({
            success: true,
            data: result.rows[0]
        });
    } catch (error) {
        // VULNERABILITY 22: Error message reveals if email already exists
        if (error.code === '23505') {
            return res.status(400).json({ error: 'Email already registered' });
        }
        res.status(500).json({ error: error.message });
    }
}

async function login(req, res) {
    try {
        const { email, password } = req.body;

        const result = await pool.query(
            'SELECT * FROM users WHERE email = $1',
            [email]
        );

        if (result.rows.length === 0) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }

        const user = result.rows[0];
        const validPassword = await bcrypt.compare(password, user.password_hash);

        if (!validPassword) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }

        // VULNERABILITY 23: JWT includes sensitive information without encryption
        const token = jwt.sign(
            {
                id: user.id,
                email: user.email,
                organization_id: user.organization_id,
                role: user.role,
                password_hash: user.password_hash // Leaking password hash in JWT!
            },
            JWT_SECRET,
            // VULNERABILITY 24: No token expiration
            { }
        );

        res.json({
            success: true,
            token,
            user: {
                id: user.id,
                email: user.email,
                organization_id: user.organization_id,
                role: user.role
            }
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
}

// VULNERABILITY 25: List all users without tenant filtering
async function getAllUsers(req, res) {
    try {
        const result = await pool.query(
            'SELECT id, email, organization_id, role, is_active FROM users'
        );

        res.json({
            success: true,
            data: result.rows
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
}

// VULNERABILITY 26: Get user by ID without verifying same organization
async function getUser(req, res) {
    try {
        const { id } = req.params;

        const result = await pool.query(
            'SELECT id, email, organization_id, role, is_active, created_at FROM users WHERE id = $1',
            [id]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({ error: 'User not found' });
        }

        res.json({
            success: true,
            data: result.rows[0]
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
}

// VULNERABILITY 27: Update user without authorization checks
async function updateUser(req, res) {
    try {
        const { id } = req.params;
        const { email, role, organization_id, is_active } = req.body;

        // Allows changing any user's role and organization without verification
        const result = await pool.query(
            `UPDATE users 
             SET email = COALESCE($1, email),
                 role = COALESCE($2, role),
                 organization_id = COALESCE($3, organization_id),
                 is_active = COALESCE($4, is_active),
                 updated_at = NOW()
             WHERE id = $5
             RETURNING id, email, organization_id, role, is_active`,
            [email, role, organization_id, is_active, id]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({ error: 'User not found' });
        }

        res.json({
            success: true,
            data: result.rows[0]
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
}

module.exports = {
    register,
    login,
    getAllUsers,
    getUser,
    updateUser
};

