
// Encrypts user's private RSA key with their password
// This ensures private keys are protected even if database is compromised

const crypto = require('crypto');

/**
 * Encrypt private key using user's password
 * Algorithm: AES-256-GCM (Galois/Counter Mode - authenticated encryption)
 * 
 * @param {string} privateKey - RSA private key (PEM format)
 * @param {string} password - User's password (plain text)
 * @returns {object} { encryptedPrivateKey, salt, iv, authTag }
 */
function encryptPrivateKey(privateKey, password) {
    try {
        // STEP 1: Generate a random salt (16 bytes)
        // Salt ensures same password produces different keys each time
        const salt = crypto.randomBytes(16);
        
        // STEP 2: Derive encryption key from password using PBKDF2
        // PBKDF2: Password-Based Key Derivation Function 2
        // 100,000 iterations makes brute force attacks expensive
        const key = crypto.pbkdf2Sync(
            password,           // User's password
            salt,               // Random salt
            100000,             // 100,000 iterations (slow = secure)
            32,                 // 32 bytes = 256 bits for AES-256
            'sha256'            // Hash algorithm
        );
        
        // STEP 3: Generate random IV (Initialization Vector)
        // IV must be unique for each encryption
        const iv = crypto.randomBytes(16);
        
        // STEP 4: Create cipher with AES-256-GCM
        // GCM: Galois/Counter Mode - provides both encryption and authentication
        const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
        
        // STEP 5: Encrypt the private key
        let encrypted = cipher.update(privateKey, 'utf8', 'hex');
        encrypted += cipher.final('hex');
        
        // STEP 6: Get authentication tag (ensures data integrity)
        // Auth tag allows detection of tampering
        const authTag = cipher.getAuthTag();
        
        console.log('🔐 Private key encrypted with password-derived key');
        
        return {
            encryptedPrivateKey: encrypted,
            salt: salt.toString('hex'),
            iv: iv.toString('hex'),
            authTag: authTag.toString('hex')
        };
        
    } catch (error) {
        console.error('❌ Private key encryption failed:', error);
        throw new Error('Failed to encrypt private key');
    }
}

/**
 * Decrypt private key using user's password
 * 
 * @param {string} encryptedPrivateKey - Encrypted private key (hex)
 * @param {string} saltHex - Salt used during encryption (hex)
 * @param {string} ivHex - IV used during encryption (hex)
 * @param {string} authTagHex - Authentication tag (hex)
 * @param {string} password - User's password (plain text)
 * @returns {string} Decrypted private key (PEM format)
 */
function decryptPrivateKey(encryptedPrivateKey, saltHex, ivHex, authTagHex, password) {
    try {
        // STEP 1: Convert hex strings back to buffers
        const salt = Buffer.from(saltHex, 'hex');
        const iv = Buffer.from(ivHex, 'hex');
        const authTag = Buffer.from(authTagHex, 'hex');
        
        // STEP 2: Derive the same key from password using same salt
        // This must produce the exact same key as during encryption
        const key = crypto.pbkdf2Sync(
            password,
            salt,
            100000,
            32,
            'sha256'
        );
        
        // STEP 3: Create decipher with AES-256-GCM
        const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
        
        // STEP 4: Set authentication tag
        // This will verify data wasn't tampered with
        decipher.setAuthTag(authTag);
        
        // STEP 5: Decrypt the private key
        let decrypted = decipher.update(encryptedPrivateKey, 'hex', 'utf8');
        decrypted += decipher.final('utf8');
        
        console.log('🔓 Private key decrypted successfully');
        
        return decrypted;
        
    } catch (error) {
        console.error('❌ Private key decryption failed:', error.message);
        
        // Common causes:
        // 1. Wrong password
        // 2. Corrupted data
        // 3. Authentication tag mismatch (data tampered)
        
        if (error.message.includes('Unsupported state or unable to authenticate data')) {
            throw new Error('Invalid password or corrupted private key');
        }
        
        throw new Error('Failed to decrypt private key');
    }
}

/**
 * Change password - Re-encrypt private key with new password
 * 
 * @param {string} encryptedPrivateKey - Current encrypted private key
 * @param {string} oldPassword - Current password
 * @param {string} newPassword - New password
 * @param {string} salt - Current salt
 * @param {string} iv - Current IV
 * @param {string} authTag - Current auth tag
 * @returns {object} New encryption parameters
 */
function reEncryptPrivateKey(encryptedPrivateKey, oldPassword, newPassword, salt, iv, authTag) {
    try {
        // STEP 1: Decrypt with old password
        const privateKey = decryptPrivateKey(encryptedPrivateKey, salt, iv, authTag, oldPassword);
        
        // STEP 2: Re-encrypt with new password (generates new salt, IV, authTag)
        const newEncryption = encryptPrivateKey(privateKey, newPassword);
        
        console.log('🔄 Private key re-encrypted with new password');
        
        return newEncryption;
        
    } catch (error) {
        console.error('❌ Re-encryption failed:', error);
        throw new Error('Failed to change password: ' + error.message);
    }
}

module.exports = {
    encryptPrivateKey,
    decryptPrivateKey,
    reEncryptPrivateKey
};
