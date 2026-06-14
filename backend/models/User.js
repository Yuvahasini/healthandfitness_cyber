
// Stores user authentication and authorization data

const mongoose = require('mongoose');

const userSchema = new mongoose.Schema({
    // Basic Information
    name: {
        type: String,
        required: true,
        trim: true
    },
    username: {
        type: String,
        required: true,
        unique: true,
        trim: true,
        lowercase: true
    },
    email: {
        type: String,
        required: true,
        unique: true,
        trim: true,
        lowercase: true
    },
    
    // SECURITY FEATURE #5: Hashed Password with Salt (bcrypt)
    passwordHash: {
        type: String,
        required: true
    },
    
    // SECURITY FEATURE #2: Role-Based Access Control (RBAC)
    // Roles: patient, doctor, nurse, trainer
    role: {
        type: String,
        required: true,
        enum: ['patient', 'doctor', 'nurse', 'trainer'],
        lowercase: true
    },
    
    // SECURITY FEATURE #1: Multi-Factor Authentication (OTP)
    otp: {
        code: {
            type: String,
            default: null
        },
        expiresAt: {
            type: Date,
            default: null
        },
        verified: {
            type: Boolean,
            default: false
        }
    },
    
    // Temporary password storage (only during login-OTP flow)
    // Used to include password in JWT for private key decryption
    // Cleared after OTP verification
    tempKeyPass: {
        type: String,
        default: null,
        select: false  // Not included in queries by default
    },
    
    // Account Status
    isActive: {
        type: Boolean,
        default: true
    },
    
    // Timestamps
    createdAt: {
        type: Date,
        default: Date.now
    },
    lastLogin: {
        type: Date,
        default: null
    }
});

// RBAC ACCESS CONTROL MATRIX:
/*
╔═══════════╦═════════════╦═══════════════╦════════╦══════════════╗
║   ROLE    ║   MEDICAL   ║ PRESCRIPTIONS ║ VITALS ║ WORKOUT PLANS║
║           ║   RECORDS   ║               ║        ║              ║
╠═══════════╬═════════════╬═══════════════╬════════╬══════════════╣
║ Patient   ║    READ     ║     READ      ║  READ  ║    READ      ║
║           ║  (own only) ║   (own only)  ║ (own)  ║  (own only)  ║
╠═══════════╬═════════════╬═══════════════╬════════╬══════════════╣
║ Doctor    ║   CREATE    ║    CREATE     ║  READ  ║    READ      ║
║           ║   UPDATE    ║    UPDATE     ║        ║              ║
╠═══════════╬═════════════╬═══════════════╬════════╬══════════════╣
║ Nurse     ║    READ     ║   NO ACCESS   ║ UPDATE ║  NO ACCESS   ║
╠═══════════╬═════════════╬═══════════════╬════════╬══════════════╣
║ Trainer   ║ NO ACCESS   ║   NO ACCESS   ║  READ  ║   CREATE     ║
║           ║             ║               ║        ║   UPDATE     ║
╚═══════════╩═════════════╩═══════════════╩════════╩══════════════╝
*/

// SECURITY NOTES:
// - Passwords hashed with bcrypt (10 rounds + unique salt per user)
// - RSA keys (2048-bit) stored in separate PEM files (not in database)
// - Private keys encrypted with user's password
// - OTP valid for 5 minutes only
// - JWT tokens expire after 24 hours
// - tempKeyPass cleared immediately after OTP verification

module.exports = mongoose.model('User', userSchema);