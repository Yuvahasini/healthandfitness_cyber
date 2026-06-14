// SECURITY FEATURE #4: AES Encrypted Medical Records

const mongoose = require('mongoose');

const medicalRecordSchema = new mongoose.Schema({
    // Patient Reference
    patientId: {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'User',
        required: true
    },
    
    // Doctor who created/updated the record
    doctorId: {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'User',
        required: true
    },
    
    // SECURITY FEATURE #4: Hybrid Encryption (RSA + AES)
    // Sensitive medical data is encrypted with AES
    encryptedData: {
        type: String,
        required: true
    },
    
    // AES key encrypted with RSA public key
    encryptedAESKey: {
        type: String,
        required: true
    },
    
    // Initialization Vector for AES decryption
    iv: {
        type: String,
        required: true
    },
    
    // Metadata (not encrypted - for indexing/searching)
    recordType: {
        type: String,
        enum: ['diagnosis', 'lab_result', 'imaging', 'general'],
        default: 'general'
    },
    
    // SECURITY FEATURE #7: Base64 Encoded Attachments
    attachments: [{
        filename: String,
        mimeType: String,
        base64Data: String,
        uploadedAt: Date
    }],
    
    // Timestamps
    createdAt: {
        type: Date,
        default: Date.now
    },
    updatedAt: {
        type: Date,
        default: Date.now
    }
});

// RBAC POLICY JUSTIFICATION:
// - Patient: Can READ their own medical records
// - Doctor: Can CREATE and UPDATE medical records
// - Nurse: Can READ medical records (for patient care)
// - Trainer: NO ACCESS (not medically qualified)

// Index for faster queries
medicalRecordSchema.index({ patientId: 1, createdAt: -1 });
medicalRecordSchema.index({ doctorId: 1 });

module.exports = mongoose.model('MedicalRecord', medicalRecordSchema);