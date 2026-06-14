// SECURITY FEATURES #4 & #6: Encryption + Digital Signature

const mongoose = require('mongoose');

const prescriptionSchema = new mongoose.Schema({
    // Patient Reference
    patientId: {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'User',
        required: true
    },
    
    // Doctor who prescribed (must be doctor role)
    doctorId: {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'User',
        required: true
    },
    
    // SECURITY FEATURE #4: AES Encrypted Prescription Data
    encryptedData: {
        type: String,
        required: true
    },
    
    // AES key encrypted with RSA
    encryptedAESKey: {
        type: String,
        required: true
    },
    
    // IV for AES decryption
    iv: {
        type: String,
        required: true
    },
    
    // SECURITY FEATURE #6: Digital Signature for Authenticity
    // Doctor signs the prescription hash with their private key
    digitalSignature: {
        hash: {
            type: String,
            required: true
        },
        signature: {
            type: String,
            required: true
        },
        signedBy: {
            type: mongoose.Schema.Types.ObjectId,
            ref: 'User'
        },
        signedAt: {
            type: Date,
            default: Date.now
        }
    },
    
    // SECURITY FEATURE #7: QR Code for Prescription
    // QR code contains encrypted prescription data for pharmacy scanning
    qrCode: {
        type: {
            qrCodeImage: {
                type: String,  // Data URL of QR code image
                default: null
            },
            qrCodeData: {
                type: String,  // Base64 encoded prescription reference
                default: null
            },
            generatedAt: {
                type: Date,
                default: null
            }
        },
        default: {}  // Default to empty object to prevent undefined errors
    },
    
    // Prescription Status
    status: {
        type: String,
        enum: ['active', 'completed', 'cancelled'],
        default: 'active'
    },
    
    // Timestamps
    createdAt: {
        type: Date,
        default: Date.now
    },
    validUntil: {
        type: Date,
        required: true
    }
});

// RBAC POLICY JUSTIFICATION:
// - Patient: Can READ their own prescriptions
// - Doctor: Can CREATE and UPDATE prescriptions (with digital signature)
// - Nurse: NO ACCESS (prescriptions are doctor-only privilege)
// - Trainer: NO ACCESS (medical domain)

// DIGITAL SIGNATURE EXPLANATION:
// When doctor creates prescription:
// 1. Prescription data is encrypted with AES
// 2. SHA-256 hash is generated from prescription content
// 3. Hash is signed with doctor's private RSA key
// 4. Signature is stored in database
// When patient views prescription:
// 1. Prescription is decrypted
// 2. Fresh hash is generated from decrypted content
// 3. Signature is verified using doctor's public key
// 4. If verified → Prescription is authentic and unmodified
//    If failed → Prescription may have been tampered with

prescriptionSchema.index({ patientId: 1, createdAt: -1 });
prescriptionSchema.index({ doctorId: 1 });

module.exports = mongoose.model('Prescription', prescriptionSchema);