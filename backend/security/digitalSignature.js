
// Security Feature #6: Data Integrity and Authenticity
// Used for doctor prescriptions to ensure they haven't been tampered with

const crypto = require('crypto');

/**
 * Generate SHA-256 hash of data
 * Hash acts as a unique fingerprint of the data
 * 
 * @param {string|object} data - Data to hash
 * @returns {string} Hex-encoded SHA-256 hash
 * 
 * SECURITY EXPLANATION:
 * - SHA-256 is a cryptographic hash function
 * - Any change to data results in completely different hash
 * - One-way function (cannot reverse hash to get original data)
 * - Collision-resistant (virtually impossible to find two inputs with same hash)
 */
function generateHash(data) {
    try {
        // Convert object to JSON string if needed
        const dataString = typeof data === 'string' ? data : JSON.stringify(data);
        
        // Generate SHA-256 hash
        const hash = crypto.createHash('sha256').update(dataString).digest('hex');
        
        return hash;
    } catch (error) {
        console.error('❌ Hash generation failed:', error);
        throw error;
    }
}

/**
 * Sign hash using RSA private key
 * Only the key owner (doctor) can create this signature
 * 
 * @param {string} hash - Hash to sign
 * @param {string} privateKey - RSA private key in PEM format
 * @returns {string} Base64-encoded digital signature
 * 
 * WORKFLOW:
 * 1. Doctor creates prescription
 * 2. Generate SHA-256 hash of prescription content
 * 3. Sign hash with doctor's private RSA key
 * 4. Store signature with prescription
 */
function signHash(hash, privateKey) {
    try {
        const sign = crypto.createSign('SHA256');
        sign.update(hash);
        sign.end();
        
        const signature = sign.sign(privateKey, 'base64');
        console.log('✅ Hash signed with private key');
        
        return signature;
    } catch (error) {
        console.error('❌ Hash signing failed:', error);
        throw error;
    }
}

/**
 * Verify signature using RSA public key
 * Anyone with doctor's public key can verify authenticity
 * 
 * @param {string} hash - Original hash of data
 * @param {string} signature - Base64-encoded signature to verify
 * @param {string} publicKey - RSA public key in PEM format
 * @returns {boolean} True if signature is valid, false otherwise
 * 
 * WORKFLOW:
 * 1. Patient requests prescription
 * 2. Generate SHA-256 hash of received prescription
 * 3. Verify signature using doctor's public key
 * 4. If valid → prescription is authentic and unmodified
 *    If invalid → prescription has been tampered with
 */
function verifySignature(hash, signature, publicKey) {
    try {
        const verify = crypto.createVerify('SHA256');
        verify.update(hash);
        verify.end();
        
        const isValid = verify.verify(publicKey, signature, 'base64');
        
        if (isValid) {
            console.log('✅ Signature verified - Document is authentic');
        } else {
            console.log('❌ Signature verification failed - Document may be tampered');
        }
        
        return isValid;
    } catch (error) {
        console.error('❌ Signature verification error:', error);
        return false;
    }
}

/**
 * Create digital signature for prescription
 * Combines hash generation and signing
 * 
 * @param {object} prescriptionData - Prescription content
 * @param {string} doctorPrivateKey - Doctor's private RSA key
 * @returns {object} Hash and signature
 */
function createPrescriptionSignature(prescriptionData, doctorPrivateKey) {
    try {
        // Step 1: Generate hash of prescription data
        const hash = generateHash(prescriptionData);
        
        // Step 2: Sign the hash with doctor's private key
        const signature = signHash(hash, doctorPrivateKey);
        
        console.log('✅ Prescription digitally signed');
        
        return { hash, signature };
    } catch (error) {
        console.error('❌ Prescription signing failed:', error);
        throw error;
    }
}

/**
 * Verify prescription signature
 * 
 * @param {object} prescriptionData - Prescription content to verify
 * @param {string} storedSignature - Signature stored in database
 * @param {string} doctorPublicKey - Doctor's public RSA key
 * @returns {boolean} True if prescription is authentic and unmodified
 */
function verifyPrescriptionSignature(prescriptionData, storedSignature, doctorPublicKey) {
    try {
        // Step 1: Generate hash of current prescription data
        const currentHash = generateHash(prescriptionData);
        
        // Step 2: Verify signature using doctor's public key
        const isValid = verifySignature(currentHash, storedSignature, doctorPublicKey);
        
        return isValid;
    } catch (error) {
        console.error('❌ Prescription verification failed:', error);
        return false;
    }
}

module.exports = {
    generateHash,
    signHash,
    verifySignature,
    createPrescriptionSignature,
    verifyPrescriptionSignature
};