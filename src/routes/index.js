const express = require('express');
const router = express.Router();

const userController = require('../controllers/userController');
const projectController = require('../controllers/projectController');
const apiKeyController = require('../controllers/apiKeyController');
const organizationController = require('../controllers/organizationController');
const { authenticateToken, authenticateApiKey, checkRole } = require('../middleware/auth');

// Public routes
router.post('/auth/register', userController.register);
router.post('/auth/login', userController.login);

// Organization routes
router.get('/organizations', authenticateToken, organizationController.getAllOrganizations);
router.get('/organizations/:slug', authenticateToken, organizationController.getOrganization);
router.post('/organizations', authenticateToken, organizationController.createOrganization);
router.put('/organizations/:id', authenticateToken, organizationController.updateOrganization);
router.get('/organizations/:id/stats', authenticateToken, organizationController.getOrganizationStats);

// User routes
router.get('/users', authenticateToken, userController.getAllUsers);
router.get('/users/:id', authenticateToken, userController.getUser);
router.put('/users/:id', authenticateToken, userController.updateUser);

// Project routes - can use either JWT or API key auth
router.get('/projects', authenticateToken, projectController.getAllProjects);
router.get('/projects/:id', authenticateToken, projectController.getProject);
router.post('/projects', authenticateToken, projectController.createProject);
router.put('/projects/:id', authenticateToken, projectController.updateProject);
router.delete('/projects/:id', authenticateToken, checkRole(['admin', 'member']), projectController.deleteProject);

// API Key routes
router.post('/api-keys', authenticateToken, apiKeyController.createApiKey);
router.get('/api-keys', authenticateToken, apiKeyController.getAllApiKeys);
router.get('/api-keys/:id', authenticateToken, apiKeyController.getApiKey);
router.delete('/api-keys/:id', authenticateToken, apiKeyController.revokeApiKey);

// API Key authenticated routes
router.get('/api/v1/projects', authenticateApiKey, projectController.getAllProjects);
router.get('/api/v1/projects/:id', authenticateApiKey, projectController.getProject);

module.exports = router;

