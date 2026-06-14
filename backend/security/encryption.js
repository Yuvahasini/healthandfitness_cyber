
// Security Feature #4: Encryption & Decryption
// AES for data encryption, RSA for key encryption

const crypto = require('crypto');
const { encryptWithRSA, decryptWithRSA, getPublicKey, getPrivateKey } = require('./keyExchange');

// AES Configuration
const ALGORITHM = 'aes-256-cbc'; // AES with 256-bit key in CBC mode
const KEY_LENGTH = 32; // 256 bits = 32 bytes
const IV_LENGTH = 16;  // Initialization Vector length

/**
 * Generate a random AES encryption key
 * Each encrypted record gets its own unique AES key for security
 * 
 * @returns {Buffer} Random 256-bit AES key
 */
function generateAESKey() {
    return crypto.randomBytes(KEY_LENGTH);
}

/**
 * Encrypt sensitive data using AES-256
 * 
 * @param {string|object} data - Data to encrypt (medical records, prescriptions, etc.)
 * @param {Buffer} aesKey - AES encryption key
 * @returns {object} Encrypted data and IV
 * 
 * SECURITY EXPLANATION:
 * - AES-256 is symmetric encryption (fast for large data)
 * - CBC mode requires an Initialization Vector (IV) for security
 * - IV is random and unique for each encryption
 * - IV can be stored openly (not secret) alongside encrypted data
 */
function encryptWithAES(data, aesKey) {
    try {
        // Convert data to JSON string if it's an object
        const dataString = typeof data === 'string' ? data : JSON.stringify(data);
        
        // Generate random IV for this encryption
        const iv = crypto.randomBytes(IV_LENGTH);
        
        // Create cipher
        const cipher = crypto.createCipheriv(ALGORITHM, aesKey, iv);
        
        // Encrypt data
        let encrypted = cipher.update(dataString, 'utf8', 'hex');
        encrypted += cipher.final('hex');
        
        return {
            encryptedData: encrypted,
            iv: iv.toString('hex')
        };
    } catch (error) {
        console.error('❌ AES Encryption failed:', error);
        throw error;
    }
}

/**
 * Decrypt AES-encrypted data
 * 
 * @param {string} encryptedData - Hex-encoded encrypted data
 * @param {Buffer} aesKey - AES decryption key
 * @param {string} iv - Hex-encoded initialization vector
 * @returns {object|string} Decrypted data (parsed as JSON if possible)
 */
function decryptWithAES(encryptedData, aesKey, iv) {
    try {
        // Convert hex IV back to Buffer
        const ivBuffer = Buffer.from(iv, 'hex');
        
        // Create decipher
        const decipher = crypto.createDecipheriv(ALGORITHM, aesKey, ivBuffer);
        
        // Decrypt data
        let decrypted = decipher.update(encryptedData, 'hex', 'utf8');
        decrypted += decipher.final('utf8');
        
        // Try to parse as JSON, return string if it fails
        try {
            return JSON.parse(decrypted);
        } catch {
            return decrypted;
        }
    } catch (error) {
        console.error('❌ AES Decryption failed:', error);
        throw error;
    }
}

/**
 * HYBRID ENCRYPTION - Encrypt data for storage
 * Combines RSA + AES for optimal security and performance
 * 
 * @param {string|object} data - Sensitive data to encrypt
 * @returns {object} Contains encryptedData, encryptedAESKey, and IV
 * 
 * WORKFLOW:
 * 1. Generate random AES key
 * 2. Encrypt data with AES (fast for large data)
 * 3. Encrypt AES key with RSA public key (secure key protection)
 * 4. Store both encrypted data and encrypted AES key
 */
function encryptData(data) {
    try {
        // Step 1: Generate random AES key for this data
        const aesKey = generateAESKey();
        
        // Step 2: Encrypt data with AES
        const { encryptedData, iv } = encryptWithAES(data, aesKey);
        
        // Step 3: Encrypt AES key with RSA public key
        const publicKey = getPublicKey();
        const encryptedAESKey = encryptWithRSA(aesKey, publicKey);
        
        console.log('✅ Data encrypted with hybrid RSA+AES encryption');
        
        return {
            encryptedData,
            encryptedAESKey,
            iv
        };
    } catch (error) {
        console.error('❌ Hybrid encryption failed:', error);
        throw error;
    }
}


/**
 * Encrypt RSA private key using user's password
 * Uses AES-256-GCM for authenticated encryption
 */
function encryptPrivateKey(privateKey, password) {
    const salt = crypto.randomBytes(16);
    const iv = crypto.randomBytes(12);

    // Derive key from password using PBKDF2
    const derivedKey = crypto.pbkdf2Sync(password, salt, 100000, 32, 'sha256');

    const cipher = crypto.createCipheriv('aes-256-gcm', derivedKey, iv);

    let encrypted = cipher.update(privateKey, 'utf8', 'hex');
    encrypted += cipher.final('hex');

    const authTag = cipher.getAuthTag();

    return {
        encryptedData: encrypted,
        salt: salt.toString('hex'),
        iv: iv.toString('hex'),
        authTag: authTag.toString('hex')
    };
}
/**
 * Decrypt RSA private key using user's password
 * Reverses encryptPrivateKey()
 */
function decryptPrivateKey(encryptedData, salt, iv, authTag, password) {
    try {
        const derivedKey = crypto.pbkdf2Sync(
            password,
            Buffer.from(salt, 'hex'),
            100000,
            32,
            'sha256'
        );

        const decipher = crypto.createDecipheriv(
            'aes-256-gcm',
            derivedKey,
            Buffer.from(iv, 'hex')
        );

        decipher.setAuthTag(Buffer.from(authTag, 'hex'));

        let decrypted = decipher.update(encryptedData, 'hex', 'utf8');
        decrypted += decipher.final('utf8');

        return decrypted;
    } catch (error) {
        console.error('❌ Private key decryption failed:', error.message);
        throw new Error('Private key decryption failed');
    }
}



/**
 * HYBRID DECRYPTION - Decrypt data from storage
 * 
 * @param {string} encryptedData - Hex-encoded encrypted data
 * @param {string} encryptedAESKey - Base64-encoded encrypted AES key
 * @param {string} iv - Hex-encoded initialization vector
 * @returns {object|string} Decrypted original data
 * 
 * WORKFLOW:
 * 1. Decrypt AES key using RSA private key
 * 2. Decrypt data using decrypted AES key
 */
function decryptData(encryptedData, encryptedAESKey, iv) {
    try {
        // Step 1: Decrypt AES key with RSA private key
        const privateKey = getPrivateKey();
        const aesKey = decryptWithRSA(encryptedAESKey, privateKey);
        
        // Step 2: Decrypt data with AES key
        const decryptedData = decryptWithAES(encryptedData, aesKey, iv);
        
        console.log('✅ Data decrypted successfully');
        
        return decryptedData;
    } catch (error) {
        console.error('❌ Hybrid decryption failed:', error);
        throw error;
    }
}

module.exports = {
    generateAESKey,
    encryptWithAES,
    decryptWithAES,
    encryptData,
    decryptData,
    encryptPrivateKey,
    decryptPrivateKey
};
