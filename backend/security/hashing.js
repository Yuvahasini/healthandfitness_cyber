
// Security Feature #5: Secure password hashing using bcrypt with salt
// NIST SP 800-63-2 Compliant Password Storage

const bcrypt = require('bcrypt');

// SALT ROUNDS - Higher = more secure but slower (10 is industry standard)
const SALT_ROUNDS = 10;

/**
 * Hash password with automatically generated salt
 * Used during user registration
 * 
 * @param {string} plainPassword - The plain text password from user
 * @returns {Promise<string>} Hashed password with embedded salt
 * 
 * SECURITY EXPLANATION:
 * - bcrypt automatically generates a unique random salt for each password
 * - Salt is embedded in the hash output (not stored separately)
 * - Protects against rainbow table attacks
 * - Slow hashing function prevents brute-force attacks
 */
async function hashPassword(plainPassword) {
    try {
        // Generate salt and hash password in one step
        const hashedPassword = await bcrypt.hash(plainPassword, SALT_ROUNDS);
        console.log('✅ Password hashed successfully with salt');
        return hashedPassword;
    } catch (error) {
        console.error('❌ Password hashing failed:', error);
        throw new Error('Password hashing failed');
    }
}

/**
 * Verify password against stored hash
 * Used during user login
 * 
 * @param {string} plainPassword - The plain text password from login attempt
 * @param {string} hashedPassword - The stored hashed password from database
 * @returns {Promise<boolean>} True if password matches, false otherwise
 * 
 * SECURITY EXPLANATION:
 * - bcrypt extracts the salt from the stored hash
 * - Applies same salt to the input password
 * - Compares resulting hash with stored hash
 * - Constant-time comparison prevents timing attacks
 */
async function verifyPassword(plainPassword, hashedPassword) {
    try {
        const isMatch = await bcrypt.compare(plainPassword, hashedPassword);
        return isMatch;
    } catch (error) {
        console.error('❌ Password verification failed:', error);
        return false;
    }
}

module.exports = {
    hashPassword,
    verifyPassword
};