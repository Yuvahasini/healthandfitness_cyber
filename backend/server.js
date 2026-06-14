

require('dotenv').config({ path: __dirname + '/.env' });

const express = require('express');
const cors = require('cors');
const connectDB = require('./config/db');
const { generateRSAKeyPair, getPublicKey } = require('./security/keyExchange');

// Import routes
const authRoutes = require('./routes/auth');
const medicalRecordRoutes = require('./routes/medicalRecords');
const prescriptionRoutes = require('./routes/prescriptions');
const vitalsRoutes = require('./routes/vitals');
const workoutPlanRoutes = require('./routes/workoutPlans');

const { initializeEmailService } = require('./services/emailService');
const { initializeKeyStorage } = require('./services/keyStorageService');

// Initialize Express app
const app = express();

// Middleware
app.use(cors());
app.use(express.json({ limit: '10mb' })); // For Base64 encoded files
console.log('🔐 Initializing services...');
initializeKeyStorage();
initializeEmailService();
// Initialize services
console.log('🔐 Initializing services...');
initializeKeyStorage();
initializeEmailService();
app.use(express.urlencoded({ extended: true }));

// Request logging middleware
app.use((req, res, next) => {
    const timestamp = new Date().toISOString();
    console.log(`[${timestamp}] ${req.method} ${req.originalUrl}`);
    next();
});

// SECURITY FEATURE #3: Generate RSA Key Pair on Server Startup
console.log('🔑 Initializing RSA Key Exchange...');
generateRSAKeyPair();
console.log('✅ Server RSA key pair generated successfully');

// Connect to MongoDB
connectDB();

// Routes

// Root endpoint
app.get('/', (req, res) => {
    res.json({
        success: true,
        message: 'Health & Fitness Vault API',
        version: '1.0.0',
        university: 'Amrita Vishwa Vidyapeetham',
        course: '23CSE313 - Foundations of Cyber Security Lab',
        securityFeatures: {
            authentication: 'NIST SP 800-63-2 (Single-Factor + Multi-Factor OTP)',
            authorization: 'Role-Based Access Control (RBAC)',
            keyExchange: 'RSA-2048',
            encryption: 'Hybrid (RSA + AES-256-CBC)',
            hashing: 'bcrypt with salt',
            digitalSignature: 'SHA-256 + RSA',
            encoding: 'Base64'
        },
        roles: ['patient', 'doctor', 'nurse', 'trainer'],
        endpoints: {
            authentication: '/api/auth',
            medicalRecords: '/api/medical-records',
            prescriptions: '/api/prescriptions',
            vitals: '/api/vitals',
            workoutPlans: '/api/workout-plans',
            publicKey: '/api/public-key'
        }
    });
});

// SECURITY FEATURE #3: Public Key endpoint for RSA key exchange
app.get('/api/public-key', (req, res) => {
    try {
        const publicKey = getPublicKey();
        
        res.status(200).json({
            success: true,
            message: 'Server public RSA key',
            publicKey: publicKey,
            keyType: 'RSA-2048',
            usage: 'Encrypt AES session keys before transmission'
        });
    } catch (error) {
        console.error('❌ Public key retrieval error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to retrieve public key.'
        });
    }
});

// API Routes
app.use('/api/auth', authRoutes);
app.use('/api/medical-records', medicalRecordRoutes);
app.use('/api/prescriptions', prescriptionRoutes);
app.use('/api/vitals', vitalsRoutes);
app.use('/api/workout-plans', workoutPlanRoutes);

// 404 handler
app.use((req, res) => {
    res.status(404).json({
        success: false,
        message: 'Endpoint not found'
    });
});

// Global error handler
app.use((err, req, res, next) => {
    console.error('❌ Unhandled error:', err);
    res.status(500).json({
        success: false,
        message: 'Internal server error',
        error: process.env.NODE_ENV === 'development' ? err.message : undefined
    });
});

// Start server
const PORT = process.env.PORT || 5000;

app.listen(PORT, () => {
    console.log('='.repeat(60));
    console.log('🏥 HEALTH & FITNESS VAULT - SECURE WEB APPLICATION');
    console.log('='.repeat(60));
    console.log(`✅ Server running on port ${PORT}`);
    console.log(`🌐 API URL: http://localhost:${PORT}`);
    console.log(`📚 Documentation: http://localhost:${PORT}/`);
    console.log('='.repeat(60));
    console.log('SECURITY FEATURES ACTIVE:');
    console.log('  ✓ Authentication (NIST SP 800-63-2)');
    console.log('  ✓ Multi-Factor Authentication (OTP)');
    console.log('  ✓ Role-Based Access Control (RBAC)');
    console.log('  ✓ RSA Key Exchange (2048-bit)');
    console.log('  ✓ Hybrid Encryption (RSA + AES-256)');
    console.log('  ✓ Password Hashing (bcrypt with salt)');
    console.log('  ✓ Digital Signatures (SHA-256 + RSA)');
    console.log('  ✓ Base64 Encoding/Decoding');
    console.log('='.repeat(60));
    console.log('📋 ACCESS CONTROL MATRIX:');
    console.log('  Patient:  Read Own Records');
    console.log('  Doctor:   Create/Update Medical Records & Prescriptions');
    console.log('  Nurse:    Update Vitals, Read Medical Records');
    console.log('  Trainer:  Create/Update Workout Plans, Read Vitals');
    console.log('='.repeat(60));
});

module.exports = app;