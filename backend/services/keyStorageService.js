
// Stores RSA keys in separate PEM files instead of database

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

/**
 * KEY STORAGE STRUCTURE:
 * 
 * /backend/keys/
 *   ├── public/
 *   │   ├── user_697abc123_public.pem
 *   │   ├── user_697def456_public.pem
 *   │   └── ...
 *   └── private/
 *       ├── user_697abc123_private.pem (encrypted)
 *       ├── user_697def456_private.pem (encrypted)
 *       └── ...
 */

// Base directories
const KEYS_BASE_DIR = path.join(__dirname, '..', 'keys');
const PUBLIC_KEYS_DIR = path.join(KEYS_BASE_DIR, 'public');
const PRIVATE_KEYS_DIR = path.join(KEYS_BASE_DIR, 'private');

/**
 * Initialize key storage directories
 */
function initializeKeyStorage() {
    try {
        // Create directories if they don't exist
        if (!fs.existsSync(KEYS_BASE_DIR)) {
            fs.mkdirSync(KEYS_BASE_DIR);
            console.log('📁 Created keys directory');
        }
        
        if (!fs.existsSync(PUBLIC_KEYS_DIR)) {
            fs.mkdirSync(PUBLIC_KEYS_DIR);
            console.log('📁 Created public keys directory');
        }
        
        if (!fs.existsSync(PRIVATE_KEYS_DIR)) {
            fs.mkdirSync(PRIVATE_KEYS_DIR);
            console.log('📁 Created private keys directory');
            
            // Set restrictive permissions on private keys directory (Unix/Linux)
            if (process.platform !== 'win32') {
                fs.chmodSync(PRIVATE_KEYS_DIR, 0o700); // Owner only: rwx------
                console.log('🔒 Set restrictive permissions on private keys directory');
            }
        }
        
        console.log('✅ Key storage initialized');
        console.log(`   Public keys: ${PUBLIC_KEYS_DIR}`);
        console.log(`   Private keys: ${PRIVATE_KEYS_DIR}`);
        
    } catch (error) {
        console.error('❌ Failed to initialize key storage:', error);
        throw error;
    }
}

/**
 * Generate file paths for user's keys
 * 
 * @param {string} userId - User's MongoDB ObjectId
 * @returns {object} File paths
 */
function getKeyPaths(userId) {
    return {
        publicKeyPath: path.join(PUBLIC_KEYS_DIR, `user_${userId}_public.pem`),
        privateKeyPath: path.join(PRIVATE_KEYS_DIR, `user_${userId}_private.pem`),
        metadataPath: path.join(PRIVATE_KEYS_DIR, `user_${userId}_metadata.json`)
    };
}

/**
 * Save public key to PEM file
 * 
 * @param {string} userId - User's MongoDB ObjectId
 * @param {string} publicKey - Public key in PEM format
 * @param {object} metadata - Additional metadata (role, name, etc.)
 */
function savePublicKey(userId, publicKey, metadata = {}) {
    try {
        const { publicKeyPath } = getKeyPaths(userId);
        
        // Add header comment to PEM file
        const pemWithHeader = `# Public Key for User: ${userId}
# Role: ${metadata.role || 'unknown'}
# Name: ${metadata.name || 'unknown'}
# Generated: ${new Date().toISOString()}
# 
${publicKey}`;
        
        fs.writeFileSync(publicKeyPath, pemWithHeader);
        
        // Set read-only permissions (Unix/Linux)
        if (process.platform !== 'win32') {
            fs.chmodSync(publicKeyPath, 0o644); // rw-r--r--
        }
        
        console.log(`✅ Public key saved: ${path.basename(publicKeyPath)}`);
        
    } catch (error) {
        console.error('❌ Failed to save public key:', error);
        throw error;
    }
}

/**
 * Save encrypted private key to PEM file
 * 
 * @param {string} userId - User's MongoDB ObjectId
 * @param {string} encryptedPrivateKey - Encrypted private key
 * @param {object} encryptionParams - Salt, IV, authTag
 * @param {object} metadata - Additional metadata
 */
function savePrivateKey(userId, encryptedPrivateKey, encryptionParams, metadata = {}) {
    try {
        const { privateKeyPath, metadataPath } = getKeyPaths(userId);
        
        // Save encrypted private key
        const pemWithHeader = `# ENCRYPTED Private Key for User: ${userId}
# Role: ${metadata.role || 'unknown'}
# Name: ${metadata.name || 'unknown'}
# Generated: ${new Date().toISOString()}
# 
# ⚠️  WARNING: This key is encrypted with user's password
# ⚠️  DO NOT modify this file manually
# ⚠️  DO NOT share this file
#
${encryptedPrivateKey}`;
        
        fs.writeFileSync(privateKeyPath, pemWithHeader);
        
        // Save encryption metadata (salt, IV, authTag)
        const metadataContent = {
            userId: userId,
            role: metadata.role,
            name: metadata.name,
            username: metadata.username,
            createdAt: new Date().toISOString(),
            encryption: {
                algorithm: 'AES-256-GCM',
                keyDerivation: 'PBKDF2',
                iterations: 100000,
                salt: encryptionParams.salt,
                iv: encryptionParams.iv,
                authTag: encryptionParams.authTag
            }
        };
        
        fs.writeFileSync(metadataPath, JSON.stringify(metadataContent, null, 2));
        
        // Set very restrictive permissions (Unix/Linux)
        if (process.platform !== 'win32') {
            fs.chmodSync(privateKeyPath, 0o600);  // rw------- (owner only)
            fs.chmodSync(metadataPath, 0o600);    // rw------- (owner only)
        }
        
        console.log(`✅ Private key saved: ${path.basename(privateKeyPath)}`);
        console.log(`✅ Metadata saved: ${path.basename(metadataPath)}`);
        
    } catch (error) {
        console.error('❌ Failed to save private key:', error);
        throw error;
    }
}

/**
 * Load public key from PEM file
 * 
 * @param {string} userId - User's MongoDB ObjectId
 * @returns {string} Public key in PEM format
 */
function loadPublicKey(userId) {
    try {
        const { publicKeyPath } = getKeyPaths(userId);
        
        if (!fs.existsSync(publicKeyPath)) {
            throw new Error(`Public key file not found for user: ${userId}`);
        }
        
        const fileContent = fs.readFileSync(publicKeyPath, 'utf8');
        
        // Remove comment lines (starting with #)
        const publicKey = fileContent
            .split('\n')
            .filter(line => !line.trim().startsWith('#'))
            .join('\n')
            .trim();
        
        console.log(`✅ Public key loaded for user: ${userId}`);
        
        return publicKey;
        
    } catch (error) {
        console.error('❌ Failed to load public key:', error);
        throw error;
    }
}

/**
 * Load encrypted private key and metadata
 * 
 * @param {string} userId - User's MongoDB ObjectId
 * @returns {object} Encrypted key and encryption parameters
 */
function loadPrivateKey(userId) {
    try {
        const { privateKeyPath, metadataPath } = getKeyPaths(userId);
        
        if (!fs.existsSync(privateKeyPath)) {
            throw new Error(`Private key file not found for user: ${userId}`);
        }
        
        if (!fs.existsSync(metadataPath)) {
            throw new Error(`Metadata file not found for user: ${userId}`);
        }
        
        // Load encrypted private key
        const fileContent = fs.readFileSync(privateKeyPath, 'utf8');
        const encryptedPrivateKey = fileContent
            .split('\n')
            .filter(line => !line.trim().startsWith('#'))
            .join('\n')
            .trim();
        
        // Load metadata
        const metadata = JSON.parse(fs.readFileSync(metadataPath, 'utf8'));
        
        console.log(`✅ Private key loaded for user: ${userId}`);
        
        return {
            encrypted: encryptedPrivateKey,
            salt: metadata.encryption.salt,
            iv: metadata.encryption.iv,
            authTag: metadata.encryption.authTag,
            metadata: {
                userId: metadata.userId,
                role: metadata.role,
                name: metadata.name,
                username: metadata.username,
                createdAt: metadata.createdAt
            }
        };
        
    } catch (error) {
        console.error('❌ Failed to load private key:', error);
        throw error;
    }
}

/**
 * Delete user's keys (when deleting user account)
 * 
 * @param {string} userId - User's MongoDB ObjectId
 */
function deleteUserKeys(userId) {
    try {
        const { publicKeyPath, privateKeyPath, metadataPath } = getKeyPaths(userId);
        
        // Delete files if they exist
        if (fs.existsSync(publicKeyPath)) {
            fs.unlinkSync(publicKeyPath);
            console.log(`🗑️  Deleted public key for user: ${userId}`);
        }
        
        if (fs.existsSync(privateKeyPath)) {
            fs.unlinkSync(privateKeyPath);
            console.log(`🗑️  Deleted private key for user: ${userId}`);
        }
        
        if (fs.existsSync(metadataPath)) {
            fs.unlinkSync(metadataPath);
            console.log(`🗑️  Deleted metadata for user: ${userId}`);
        }
        
    } catch (error) {
        console.error('❌ Failed to delete user keys:', error);
        throw error;
    }
}

/**
 * List all stored keys (for admin purposes)
 * 
 * @returns {object} Lists of public and private keys
 */
function listAllKeys() {
    try {
        const publicKeys = fs.readdirSync(PUBLIC_KEYS_DIR)
            .filter(file => file.endsWith('_public.pem'));
        
        const privateKeys = fs.readdirSync(PRIVATE_KEYS_DIR)
            .filter(file => file.endsWith('_private.pem'));
        
        console.log(`📊 Key storage statistics:`);
        console.log(`   Public keys: ${publicKeys.length}`);
        console.log(`   Private keys: ${privateKeys.length}`);
        
        return {
            publicKeys: publicKeys,
            privateKeys: privateKeys,
            totalUsers: publicKeys.length
        };
        
    } catch (error) {
        console.error('❌ Failed to list keys:', error);
        throw error;
    }
}

/**
 * Check if keys exist for user
 * 
 * @param {string} userId - User's MongoDB ObjectId
 * @returns {object} Existence status
 */
function keysExist(userId) {
    const { publicKeyPath, privateKeyPath } = getKeyPaths(userId);
    
    return {
        publicKey: fs.existsSync(publicKeyPath),
        privateKey: fs.existsSync(privateKeyPath),
        both: fs.existsSync(publicKeyPath) && fs.existsSync(privateKeyPath)
    };
}

/**
 * Get key file sizes (for monitoring)
 * 
 * @param {string} userId - User's MongoDB ObjectId
 * @returns {object} File sizes in bytes
 */
function getKeyFileSizes(userId) {
    try {
        const { publicKeyPath, privateKeyPath } = getKeyPaths(userId);
        
        return {
            publicKey: fs.existsSync(publicKeyPath) ? fs.statSync(publicKeyPath).size : 0,
            privateKey: fs.existsSync(privateKeyPath) ? fs.statSync(privateKeyPath).size : 0
        };
        
    } catch (error) {
        console.error('❌ Failed to get key file sizes:', error);
        return { publicKey: 0, privateKey: 0 };
    }
}

module.exports = {
    initializeKeyStorage,
    savePublicKey,
    savePrivateKey,
    loadPublicKey,
    loadPrivateKey,
    deleteUserKeys,
    listAllKeys,
    keysExist,
    getKeyFileSizes,
    getKeyPaths
};

/*
ADVANTAGES OF FILE-BASED KEY STORAGE:

1. ✅ SECURITY:
   - Keys not in database (separate attack surface)
   - File-level permissions (OS-level security)
   - Easy to encrypt entire directory
   - Can use Hardware Security Module (HSM) for storage

2. ✅ BACKUP:
   - Easy to backup separately from database
   - Can use encrypted backups
   - Simple file copy operations
   - Version control possible

3. ✅ PERFORMANCE:
   - Faster file I/O than database queries
   - No database overhead
   - Can cache in memory
   - Parallel access possible

4. ✅ COMPLIANCE:
   - HIPAA: Separate key storage recommended
   - PCI-DSS: Keys separate from data
   - Audit trail: File system logs
   - Key rotation: Replace files

5. ✅ ADMINISTRATION:
   - Easy to inspect keys
   - Standard PEM format
   - Compatible with OpenSSL tools
   - Easy migration

DISADVANTAGES:

1. ⚠️ FILE SYSTEM DEPENDENCY:
   - Harder in containerized environments (need volume mounts)
   - Scaling: Need shared file system
   - Cloud: Need object storage integration

2. ⚠️ SYNCHRONIZATION:
   - Database-file consistency
   - Transaction management
   - Atomic operations needed

BEST FOR:
- Single-server deployments ✅
- High-security requirements ✅
- Compliance requirements ✅
- Development/demonstration ✅

NOT IDEAL FOR:
- Distributed systems ❌
- Serverless architectures ❌
- Auto-scaling environments ❌

FOR YOUR PROJECT: PERFECT! ✅

VIVA ANSWER:

Q: Why store keys in files instead of database?

A: "We store RSA keys in separate PEM files for enhanced security and compliance:

1. **Separation of Concerns**: Keys are on a different attack surface than data
2. **File Permissions**: OS-level protection (read-only public, restricted private)
3. **Compliance**: HIPAA recommends separating cryptographic keys from data
4. **Backup**: Can backup keys separately with different encryption
5. **Standard Format**: PEM files work with standard tools like OpenSSL
6. **Performance**: Faster file I/O than database queries

The private keys are still encrypted with user passwords, and file permissions
ensure only the application can access them. This follows defense-in-depth
security principles."
*/