require('dotenv').config();
const pool = require('./database');
const bcrypt = require('bcrypt');
const { v4: uuidv4 } = require('uuid');

const initDatabase = async () => {
  try {
    console.log('Initializing database...');

    // Create tables
    await pool.query(`
      CREATE TABLE IF NOT EXISTS organizations (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        name VARCHAR(255) NOT NULL,
        subscription_tier VARCHAR(50) DEFAULT 'free',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        is_active BOOLEAN DEFAULT true
      );
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS users (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        organization_id UUID REFERENCES organizations(id),
        email VARCHAR(255) UNIQUE NOT NULL,
        password_hash VARCHAR(255) NOT NULL,
        role VARCHAR(50) NOT NULL,
        full_name VARCHAR(255),
        is_active BOOLEAN DEFAULT true,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      );
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS projects (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        organization_id UUID REFERENCES organizations(id),
        name VARCHAR(255) NOT NULL,
        description TEXT,
        owner_id UUID REFERENCES users(id),
        budget DECIMAL(10,2),
        status VARCHAR(50) DEFAULT 'active',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      );
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS api_keys (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        organization_id UUID REFERENCES organizations(id),
        user_id UUID REFERENCES users(id),
        key_value VARCHAR(255) UNIQUE NOT NULL,
        key_name VARCHAR(255),
        permissions TEXT,
        is_active BOOLEAN DEFAULT true,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        last_used_at TIMESTAMP
      );
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS audit_logs (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        organization_id UUID,
        user_id UUID,
        action VARCHAR(255),
        resource_type VARCHAR(100),
        resource_id UUID,
        details TEXT,
        ip_address VARCHAR(45),
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      );
    `);

    console.log('Tables created successfully.');

    // Seed data
    console.log('Seeding test data...');

    // Create organizations
    const org1Result = await pool.query(
      `INSERT INTO organizations (id, name, subscription_tier, is_active) 
       VALUES ($1, $2, $3, $4) 
       ON CONFLICT DO NOTHING RETURNING id`,
      [uuidv4(), 'Acme Corporation', 'enterprise', true]
    );

    const org2Result = await pool.query(
      `INSERT INTO organizations (id, name, subscription_tier, is_active) 
       VALUES ($1, $2, $3, $4) 
       ON CONFLICT DO NOTHING RETURNING id`,
      [uuidv4(), 'TechStart Inc', 'professional', true]
    );

    const org3Result = await pool.query(
      `INSERT INTO organizations (id, name, subscription_tier, is_active) 
       VALUES ($1, $2, $3, $4) 
       ON CONFLICT DO NOTHING RETURNING id`,
      [uuidv4(), 'Startup Labs', 'free', true]
    );

    // Get organization IDs
    const orgs = await pool.query('SELECT id, name FROM organizations');
    const org1Id = orgs.rows[0].id;
    const org2Id = orgs.rows[1].id;
    const org3Id = orgs.rows[2].id;

    // Create users
    const password = await bcrypt.hash('Password123!', 10);

    const users = [
      { id: uuidv4(), orgId: org1Id, email: 'admin@acme.com', role: 'admin', name: 'John Admin' },
      { id: uuidv4(), orgId: org1Id, email: 'member@acme.com', role: 'member', name: 'Jane Member' },
      { id: uuidv4(), orgId: org1Id, email: 'viewer@acme.com', role: 'viewer', name: 'Bob Viewer' },
      { id: uuidv4(), orgId: org2Id, email: 'admin@techstart.com', role: 'admin', name: 'Alice Tech' },
      { id: uuidv4(), orgId: org2Id, email: 'member@techstart.com', role: 'member', name: 'Charlie Dev' },
      { id: uuidv4(), orgId: org3Id, email: 'admin@startup.com', role: 'admin', name: 'David Startup' },
    ];

    for (const user of users) {
      await pool.query(
        `INSERT INTO users (id, organization_id, email, password_hash, role, full_name, is_active)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (email) DO NOTHING`,
        [user.id, user.orgId, user.email, password, user.role, user.name, true]
      );
    }

    console.log('Users created. Login credentials:');
    users.forEach(u => console.log(`  ${u.email} / Password123!`));

    // Create projects
    const projectsData = [
      { orgId: org1Id, userId: users[0].id, name: 'Project Alpha', description: 'Strategic initiative', budget: 100000 },
      { orgId: org1Id, userId: users[1].id, name: 'Project Beta', description: 'Product development', budget: 50000 },
      { orgId: org1Id, userId: users[0].id, name: 'Project Gamma', description: 'Research project', budget: 75000 },
      { orgId: org2Id, userId: users[3].id, name: 'TechStart Platform', description: 'Core platform', budget: 200000 },
      { orgId: org2Id, userId: users[4].id, name: 'Mobile App', description: 'Mobile development', budget: 80000 },
      { orgId: org3Id, userId: users[5].id, name: 'MVP Development', description: 'Initial product', budget: 25000 },
    ];

    for (const project of projectsData) {
      await pool.query(
        `INSERT INTO projects (organization_id, owner_id, name, description, budget, status)
         VALUES ($1, $2, $3, $4, $5, $6)`,
        [project.orgId, project.userId, project.name, project.description, project.budget, 'active']
      );
    }

    // Create API keys
    const apiKeysData = [
      { orgId: org1Id, userId: users[0].id, keyValue: 'acme_prod_key_' + uuidv4(), name: 'Production Key', perms: 'read,write' },
      { orgId: org1Id, userId: users[1].id, keyValue: 'acme_dev_key_' + uuidv4(), name: 'Development Key', perms: 'read' },
      { orgId: org2Id, userId: users[3].id, keyValue: 'tech_api_key_' + uuidv4(), name: 'API Key', perms: 'read,write,delete' },
      { orgId: org3Id, userId: users[5].id, keyValue: 'startup_key_' + uuidv4(), name: 'Test Key', perms: 'read' },
    ];

    for (const apiKey of apiKeysData) {
      await pool.query(
        `INSERT INTO api_keys (organization_id, user_id, key_value, key_name, permissions, is_active)
         VALUES ($1, $2, $3, $4, $5, $6)`,
        [apiKey.orgId, apiKey.userId, apiKey.keyValue, apiKey.name, apiKey.perms, true]
      );
    }

    console.log('Database initialization completed successfully!');
    process.exit(0);
  } catch (error) {
    console.error('Database initialization failed:', error);
    process.exit(1);
  }
};

initDatabase();

