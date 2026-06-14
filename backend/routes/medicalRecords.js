
// SECURITY FEATURE #4: Encrypted Medical Data Storage
// SECURITY FEATURE #2: RBAC Enforcement

const express = require('express');
const router = express.Router();
const MedicalRecord = require('../models/MedicalRecord');
const { authenticateToken } = require('../middleware/authMiddleware');
const { requireRole, checkPermission, checkOwnership } = require('../middleware/roleMiddleware');
const { encryptData, decryptData } = require('../security/encryption');
const { encodeFile } = require('../security/encoding');

// All routes require authentication
router.use(authenticateToken);

/**
 * ROUTE: POST /api/medical-records
 * Create new medical record (Doctor only)
 * RBAC: Only doctors can create medical records
 */
router.post('/', requireRole('doctor'), checkPermission('medical_record', 'create'), async (req, res) => {
    try {
        const { patientId, recordType, diagnosis, symptoms, treatment, notes, attachment } = req.body;
        
        if (!patientId) {
            return res.status(400).json({
                success: false,
                message: 'Patient ID is required.'
            });
        }
        
        // Prepare sensitive data for encryption
        const medicalData = {
            diagnosis: diagnosis || '',
            symptoms: symptoms || '',
            treatment: treatment || '',
            notes: notes || '',
            createdBy: req.user.name,
            createdAt: new Date()
        };
        
        console.log('🔐 Encrypting medical record data...');
        
        // SECURITY: Encrypt medical data with hybrid RSA+AES
        const { encryptedData, encryptedAESKey, iv } = encryptData(medicalData);
        
        // Handle file attachment if provided
        let attachments = [];
        if (attachment && attachment.data && attachment.filename) {
            const encodedFile = encodeFile(
                Buffer.from(attachment.data, 'base64'),
                attachment.mimeType
            );
            
            attachments.push({
                filename: attachment.filename,
                mimeType: attachment.mimeType,
                base64Data: encodedFile.data,
                uploadedAt: new Date()
            });
        }
        
        // Create medical record
        const medicalRecord = new MedicalRecord({
            patientId,
            doctorId: req.user.userId,
            encryptedData,
            encryptedAESKey,
            iv,
            recordType: recordType || 'general',
            attachments
        });
        
        await medicalRecord.save();
        
        console.log(`✅ Medical record created and encrypted for patient: ${patientId}`);
        
        res.status(201).json({
            success: true,
            message: 'Medical record created successfully.',
            data: {
                recordId: medicalRecord._id,
                patientId: medicalRecord.patientId,
                recordType: medicalRecord.recordType,
                createdAt: medicalRecord.createdAt
            }
        });
        
    } catch (error) {
        console.error('❌ Medical record creation error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to create medical record.'
        });
    }
});

/**
 * ROUTE: GET /api/medical-records/patient/:patientId
 * Get all medical records for a patient
 * RBAC: Patient (own only), Doctor, Nurse can read
 */
router.get('/patient/:patientId', 
    checkPermission('medical_record', 'read'), 
    checkOwnership(),
    async (req, res) => {
    try {
        const { patientId } = req.params;
        
        // Find all medical records for patient
        const records = await MedicalRecord.find({ patientId })
            .populate('doctorId', 'name username')
            .sort({ createdAt: -1 });
        
        if (records.length === 0) {
            return res.status(404).json({
                success: false,
                message: 'No medical records found.'
            });
        }
        
        console.log(`🔓 Decrypting ${records.length} medical records...`);
        
        // Decrypt each record
        const decryptedRecords = records.map(record => {
            try {
                const decryptedData = decryptData(
                    record.encryptedData,
                    record.encryptedAESKey,
                    record.iv
                );
                
                return {
                    id: record._id,
                    patientId: record.patientId,
                    doctor: record.doctorId,
                    recordType: record.recordType,
                    data: decryptedData,
                    attachments: record.attachments.length,
                    createdAt: record.createdAt
                };
            } catch (err) {
                console.error('❌ Decryption failed for record:', record._id);
                return null;
            }
        }).filter(r => r !== null);
        
        res.status(200).json({
            success: true,
            count: decryptedRecords.length,
            data: decryptedRecords
        });
        
    } catch (error) {
        console.error('❌ Medical records retrieval error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to retrieve medical records.'
        });
    }
});

/**
 * ROUTE: GET /api/medical-records/:id
 * Get specific medical record by ID
 */
router.get('/:id', checkPermission('medical_record', 'read'), async (req, res) => {
    try {
        const { id } = req.params;
        
        const record = await MedicalRecord.findById(id)
            .populate('doctorId', 'name username')
            .populate('patientId', 'name username');
        
        if (!record) {
            return res.status(404).json({
                success: false,
                message: 'Medical record not found.'
            });
        }
        
        // Check ownership for patients
        if (req.user.role === 'patient' && record.patientId._id.toString() !== req.user.userId.toString()) {
            return res.status(403).json({
                success: false,
                message: 'Access denied. You can only view your own records.'
            });
        }
        
        console.log('🔓 Decrypting medical record...');
        
        // Decrypt data
        const decryptedData = decryptData(
            record.encryptedData,
            record.encryptedAESKey,
            record.iv
        );
        
        res.status(200).json({
            success: true,
            data: {
                id: record._id,
                patient: record.patientId,
                doctor: record.doctorId,
                recordType: record.recordType,
                data: decryptedData,
                attachments: record.attachments,
                createdAt: record.createdAt
            }
        });
        
    } catch (error) {
        console.error('❌ Medical record retrieval error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to retrieve medical record.'
        });
    }
});

/**
 * ROUTE: PUT /api/medical-records/:id
 * Update medical record (Doctor only)
 */
router.put('/:id', requireRole('doctor'), checkPermission('medical_record', 'update'), async (req, res) => {
    try {
        const { id } = req.params;
        const { diagnosis, symptoms, treatment, notes } = req.body;
        
        const record = await MedicalRecord.findById(id);
        
        if (!record) {
            return res.status(404).json({
                success: false,
                message: 'Medical record not found.'
            });
        }
        
        // Prepare updated data
        const updatedData = {
            diagnosis: diagnosis || '',
            symptoms: symptoms || '',
            treatment: treatment || '',
            notes: notes || '',
            updatedBy: req.user.name,
            updatedAt: new Date()
        };
        
        console.log('🔐 Encrypting updated medical record...');
        
        // Re-encrypt with new data
        const { encryptedData, encryptedAESKey, iv } = encryptData(updatedData);
        
        record.encryptedData = encryptedData;
        record.encryptedAESKey = encryptedAESKey;
        record.iv = iv;
        record.updatedAt = new Date();
        
        await record.save();
        
        console.log(`✅ Medical record updated: ${id}`);
        
        res.status(200).json({
            success: true,
            message: 'Medical record updated successfully.',
            data: {
                recordId: record._id,
                updatedAt: record.updatedAt
            }
        });
        
    } catch (error) {
        console.error('❌ Medical record update error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to update medical record.'
        });
    }
});

module.exports = router;