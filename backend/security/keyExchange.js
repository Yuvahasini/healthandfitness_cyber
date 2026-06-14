
// Security Feature #3: RSA Key Generation and Exchange
// Used for secure AES key encryption

const crypto = require('crypto');

// Store RSA key pairs (in production, use secure key management)
let serverKeyPair = null;

/**
 * Generate RSA Public/Private Key Pair
 * Called when server starts
 * 
 * RSA-2048 provides strong security for key exchange
 * 
 * SECURITY EXPLANATION:
 * - RSA asymmetric encryption enables secure key exchange
 * - Public key can be shared openly
 * - Private key must be kept secret on server
 * - Used to encrypt/decrypt AES session keys
 */
function generateRSAKeyPair() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048, // Key size in bits (2048 is secure standard)
        publicKeyEncoding: {
            type: 'spki',
            format: 'pem'
        },
        privateKeyEncoding: {
            type: 'pkcs8',
            format: 'pem'
        }
    });

    serverKeyPair = { publicKey, privateKey };
    console.log('✅ RSA Key Pair Generated (2048-bit)');
    return serverKeyPair;
}

/**
 * Get server's public key (safe to share)
 * Clients use this to encrypt AES keys
 */
function getPublicKey() {
    if (!serverKeyPair) {
        generateRSAKeyPair();
    }
    return serverKeyPair.publicKey;
}

/**
 * Get server's private key (must remain secret)
 * Only used server-side for decryption
 */
function getPrivateKey() {
    if (!serverKeyPair) {
        generateRSAKeyPair();
    }
    return serverKeyPair.privateKey;
}

/**
 * Encrypt data using RSA public key
 * Used to encrypt AES session keys before storage
 * 
 * @param {Buffer|string} data - Data to encrypt (typically an AES key)
 * @param {string} publicKey - RSA public key in PEM format
 * @returns {string} Base64-encoded encrypted data
 */
function encryptWithRSA(data, publicKey) {
    try {
        const buffer = Buffer.isBuffer(data) ? data : Buffer.from(data);
        const encrypted = crypto.publicEncrypt(
            {
                key: publicKey,
                padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
                oaepHash: 'sha256'
            },
            buffer
        );
        return encrypted.toString('base64');
    } catch (error) {
        console.error('❌ RSA Encryption failed:', error);
        throw error;
    }
}

/**
 * Decrypt data using RSA private key
 * Used to decrypt AES session keys for data access
 * 
 * @param {string} encryptedData - Base64-encoded encrypted data
 * @param {string} privateKey - RSA private key in PEM format
 * @returns {Buffer} Decrypted data as Buffer
 */
function decryptWithRSA(encryptedData, privateKey) {
    try {
        const buffer = Buffer.from(encryptedData, 'base64');
        const decrypted = crypto.privateDecrypt(
            {
                key: privateKey,
                padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
                oaepHash: 'sha256'
            },
            buffer
        );
        return decrypted;
    } catch (error) {
        console.error('❌ RSA Decryption failed:', error);
        throw error;
    }
}

/**
 * Generate user-specific RSA key pair
 * Each doctor gets their own key pair for digital signatures
 */
function generateUserKeyPair() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: {
            type: 'spki',
            format: 'pem'
        },
        privateKeyEncoding: {
            type: 'pkcs8',
            format: 'pem'
        }
    });
    
    return { publicKey, privateKey };
}

module.exports = {
    generateRSAKeyPair,
    getPublicKey,
    getPrivateKey,
    encryptWithRSA,
    decryptWithRSA,
    generateUserKeyPair
};