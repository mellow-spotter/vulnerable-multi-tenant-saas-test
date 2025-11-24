require('dotenv').config();
const express = require('express');
const bodyParser = require('body-parser');
const cors = require('cors');
const swaggerUi = require('swagger-ui-express');
const YAML = require('yamljs');
const path = require('path');

const authRoutes = require('./routes/auth');
const projectRoutes = require('./routes/projects');
const apiKeyRoutes = require('./routes/apikeys');
const organizationRoutes = require('./routes/organizations');
const securityRoutes = require('./routes/security');  // NEW: AWS Bedrock security analysis

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(cors());
app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));

// VULNERABILITY 41: No rate limiting middleware
// VULNERABILITY 42: No request size limits (DoS potential)
// VULNERABILITY 43: No CSRF protection
// VULNERABILITY 44: Verbose error handling exposes stack traces

// Swagger documentation
try {
  const swaggerDocument = YAML.load(path.join(__dirname, '../openapi.yaml'));
  app.use('/api-docs', swaggerUi.serve, swaggerUi.setup(swaggerDocument));
} catch (error) {
  console.log('Swagger documentation not available:', error.message);
}

// Routes
app.use('/api/auth', authRoutes);
app.use('/api/projects', projectRoutes);
app.use('/api/apikeys', apiKeyRoutes);
app.use('/api/organizations', organizationRoutes);
app.use('/api/security', securityRoutes);  // NEW: AWS Bedrock-powered security analysis

// Health check
app.get('/health', (req, res) => {
  res.json({ 
    status: 'healthy',
    timestamp: new Date().toISOString(),
    // VULNERABILITY 45: Environment disclosure
    environment: process.env.NODE_ENV,
    database: process.env.DB_HOST
  });
});

// VULNERABILITY 46: Debug endpoint in production
app.get('/debug/config', (req, res) => {
  res.json({
    env: process.env,
    config: {
      jwtSecret: process.env.JWT_SECRET,
      dbPassword: process.env.DB_PASSWORD
    }
  });
});

// Global error handler
app.use((err, req, res, next) => {
  console.error(err.stack);
  
  // VULNERABILITY 47: Detailed error messages in production
  res.status(err.status || 500).json({
    error: err.message,
    stack: err.stack,
    details: err
  });
});

// 404 handler
app.use((req, res) => {
  res.status(404).json({ error: 'Route not found' });
});

app.listen(PORT, () => {
  console.log(`
╔═══════════════════════════════════════════════════════════╗
║   Multi-Tenant SaaS Application (Vulnerable Test App)    ║
╠═══════════════════════════════════════════════════════════╣
║   Server running on: http://localhost:${PORT}               ║
║   API Documentation: http://localhost:${PORT}/api-docs      ║
║   Status: READY FOR SECURITY TESTING                      ║
╚═══════════════════════════════════════════════════════════╝

WARNING: This application contains intentional security 
vulnerabilities for testing purposes. DO NOT use in production!

Test credentials:
  - admin@acme.com / Password123!
  - member@acme.com / Password123!
  - admin@techstart.com / Password123!
  `);
});

module.exports = app;
