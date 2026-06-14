// SECURITY FEATURE #4: AES Encrypted Workout Plans

const mongoose = require('mongoose');

const workoutPlanSchema = new mongoose.Schema({
    // Patient/Client Reference
    patientId: {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'User',
        required: true
    },
    
    // Fitness Trainer who created the plan
    trainerId: {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'User',
        required: true
    },
    
    // SECURITY FEATURE #4: Encrypted Workout Plan Data
    // Workout plans may contain personal fitness goals, body metrics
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
    
    // Metadata (not encrypted)
    planName: {
        type: String,
        required: true
    },
    
    duration: {
        type: String,
        default: ''
    },
    
    status: {
        type: String,
        enum: ['active', 'completed', 'paused'],
        default: 'active'
    },
    
    // Timestamps
    createdAt: {
        type: Date,
        default: Date.now
    },
    updatedAt: {
        type: Date,
        default: Date.now
    },
    startsOn: {
        type: Date,
        default: null
    },
    endsOn: {
        type: Date,
        default: null
    }
});

// RBAC POLICY JUSTIFICATION:
// - Patient: Can READ their own workout plans
// - Doctor: Can READ workout plans (to ensure medical safety)
// - Nurse: NO ACCESS (outside their responsibility)
// - Trainer: Can CREATE and UPDATE workout plans

// WHY WORKOUT PLANS ARE ENCRYPTED:
// - Contains personal fitness goals and body measurements
// - Privacy protection for client data
// - Prevents unauthorized modification

workoutPlanSchema.index({ patientId: 1, createdAt: -1 });
workoutPlanSchema.index({ trainerId: 1 });

module.exports = mongoose.model('WorkoutPlan', workoutPlanSchema);