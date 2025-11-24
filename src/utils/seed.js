const { pool } = require('../config/database');
const bcrypt = require('bcrypt');

async function seed() {
    try {
        console.log('🌱 Seeding database...');

        // Create organizations
        const orgs = await pool.query(`
            INSERT INTO organizations (name, slug, subscription_tier) VALUES
            ('Acme Corporation', 'acme', 'enterprise'),
            ('TechStart Inc', 'techstart', 'pro'),
            ('SmallBiz LLC', 'smallbiz', 'free')
            ON CONFLICT (slug) DO NOTHING
            RETURNING *
        `);

        console.log(`✓ Created ${orgs.rows.length} organizations`);

        // Create users
        const password = await bcrypt.hash('password123', 10);
        
        const users = await pool.query(`
            INSERT INTO users (organization_id, email, password_hash, role) VALUES
            (1, 'admin@acme.com', $1, 'admin'),
            (1, 'user@acme.com', $1, 'member'),
            (1, 'viewer@acme.com', $1, 'viewer'),
            (2, 'admin@techstart.com', $1, 'admin'),
            (2, 'dev@techstart.com', $1, 'member'),
            (3, 'owner@smallbiz.com', $1, 'admin')
            ON CONFLICT (email) DO NOTHING
            RETURNING *
        `, [password]);

        console.log(`✓ Created ${users.rows.length} users`);

        // Create projects
        const projects = await pool.query(`
            INSERT INTO projects (organization_id, name, description, owner_id, is_private) VALUES
            (1, 'Project Alpha', 'Enterprise main project', 1, true),
            (1, 'Project Beta', 'Secondary project', 2, true),
            (1, 'Public Demo', 'Public showcase', 1, false),
            (2, 'MVP Development', 'Startup MVP', 4, true),
            (2, 'Marketing Site', 'Company website', 5, false),
            (3, 'Small Business App', 'Internal tool', 6, true)
            ON CONFLICT DO NOTHING
            RETURNING *
        `);

        console.log(`✓ Created ${projects.rows.length} projects`);

        // Create API keys
        const apiKeys = await pool.query(`
            INSERT INTO api_keys (organization_id, user_id, key_value, name, scopes, is_active) VALUES
            (1, 1, 'sk_acme_prod_12345', 'Production API Key', 'read,write', true),
            (1, 2, 'sk_acme_dev_67890', 'Development API Key', 'read', true),
            (2, 4, 'sk_techstart_main_11111', 'Main API Key', 'read,write', true),
            (3, 6, 'sk_smallbiz_key_22222', 'Business API Key', 'read', true)
            ON CONFLICT (key_value) DO NOTHING
            RETURNING *
        `);

        console.log(`✓ Created ${apiKeys.rows.length} API keys`);

        // Create audit logs
        await pool.query(`
            INSERT INTO audit_logs (organization_id, user_id, action, resource_type, resource_id, ip_address) VALUES
            (1, 1, 'project.create', 'project', 1, '192.168.1.1'),
            (1, 2, 'project.view', 'project', 1, '192.168.1.2'),
            (2, 4, 'api_key.create', 'api_key', 3, '10.0.0.1'),
            (3, 6, 'user.login', 'user', 6, '172.16.0.1')
        `);

        console.log('✓ Created audit logs');

        console.log('\n🎉 Database seeding completed successfully!\n');
        console.log('Test Credentials:');
        console.log('==================');
        console.log('Org 1 (Acme): admin@acme.com / password123');
        console.log('Org 2 (TechStart): admin@techstart.com / password123');
        console.log('Org 3 (SmallBiz): owner@smallbiz.com / password123');
        console.log('\nAPI Keys:');
        console.log('==================');
        console.log('Acme Prod: sk_acme_prod_12345');
        console.log('Acme Dev: sk_acme_dev_67890');
        console.log('TechStart: sk_techstart_main_11111');
        console.log('SmallBiz: sk_smallbiz_key_22222\n');

    } catch (error) {
        console.error('❌ Seeding failed:', error);
        throw error;
    }
}

seed()
    .catch(console.error);

