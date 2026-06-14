// Patient vital signs (blood pressure, heart rate, etc.)

const mongoose = require('mongoose');

const vitalsSchema = new mongoose.Schema({
    // Patient Reference
    patientId: {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'User',
        required: true
    },
    
    // Nurse who recorded the vitals
    nurseId: {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'User',
        default: null
    },
    
    // Vital Signs Data (not encrypted - needed for medical alerts/monitoring)
    bloodPressure: {
        systolic: {
            type: Number,
            required: true
        },
        diastolic: {
            type: Number,
            required: true
        }
    },
    
    heartRate: {
        type: Number,
        required: true
    },
    
    temperature: {
        type: Number,
        default: null
    },
    
    respiratoryRate: {
        type: Number,
        default: null
    },
    
    oxygenSaturation: {
        type: Number,
        default: null
    },
    
    weight: {
        type: Number,
        default: null
    },
    
    // Additional Notes
    notes: {
        type: String,
        default: ''
    },
    
    // Timestamp
    recordedAt: {
        type: Date,
        default: Date.now
    }
});

// RBAC POLICY JUSTIFICATION:
// - Patient: Can READ their own vitals
// - Doctor: Can READ vitals (for diagnosis and treatment)
// - Nurse: Can UPDATE vitals (primary responsibility)
// - Trainer: Can READ vitals (to adjust workout intensity based on health)

// WHY VITALS ARE NOT ENCRYPTED:
// - Vitals need to be quickly accessible for medical emergencies
// - Medical staff needs to see trends and generate alerts
// - Database-level encryption can be used for additional security

vitalsSchema.index({ patientId: 1, recordedAt: -1 });
vitalsSchema.index({ nurseId: 1 });

module.exports = mongoose.model('Vitals', vitalsSchema);