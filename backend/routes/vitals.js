
// SECURITY FEATURE #2: RBAC - Nurse can update, others can read

const express = require('express');
const router = express.Router();
const Vitals = require('../models/Vitals');
const { authenticateToken } = require('../middleware/authMiddleware');
const { checkPermission, checkOwnership } = require('../middleware/roleMiddleware');

// All routes require authentication
router.use(authenticateToken);

/**
 * ROUTE: POST /api/vitals
 * Record patient vitals (Nurse only)
 * RBAC: Only nurses can create/update vitals
 */
router.post('/', checkPermission('vitals', 'create'), async (req, res) => {
    try {
        const { 
            patientId, 
            bloodPressureSystolic,
            bloodPressureDiastolic,
            heartRate,
            temperature,
            respiratoryRate,
            oxygenSaturation,
            weight,
            notes 
        } = req.body;
        
        if (!patientId || !bloodPressureSystolic || !bloodPressureDiastolic || !heartRate) {
            return res.status(400).json({
                success: false,
                message: 'Patient ID, blood pressure, and heart rate are required.'
            });
        }
        
        // Create vitals record
        const vitals = new Vitals({
            patientId,
            nurseId: req.user.userId,
            bloodPressure: {
                systolic: bloodPressureSystolic,
                diastolic: bloodPressureDiastolic
            },
            heartRate,
            temperature,
            respiratoryRate,
            oxygenSaturation,
            weight,
            notes
        });
        
        await vitals.save();
        
        console.log(`✅ Vitals recorded for patient: ${patientId} by ${req.user.username}`);
        
        res.status(201).json({
            success: true,
            message: 'Vitals recorded successfully.',
            data: {
                vitalsId: vitals._id,
                patientId: vitals.patientId,
                bloodPressure: vitals.bloodPressure,
                heartRate: vitals.heartRate,
                recordedAt: vitals.recordedAt
            }
        });
        
    } catch (error) {
        console.error('❌ Vitals recording error:', error);
        console.error('Error details:', error.message);
        console.error('Stack trace:', error.stack);
        res.status(500).json({
            success: false,
            message: 'Failed to record vitals: ' + error.message
        });
    }
});

/**
 * ROUTE: GET /api/vitals/patient/:patientId
 * Get all vitals for a patient
 * RBAC: Patient (own), Doctor, Nurse, Trainer can read
 */
router.get('/patient/:patientId',
    checkPermission('vitals', 'read'),
    checkOwnership(),
    async (req, res) => {
    try {
        const { patientId } = req.params;
        
        const vitalsRecords = await Vitals.find({ patientId })
            .populate('nurseId', 'name username')
            .sort({ recordedAt: -1 });
        
        if (vitalsRecords.length === 0) {
            return res.status(404).json({
                success: false,
                message: 'No vitals records found.'
            });
        }
        
        res.status(200).json({
            success: true,
            count: vitalsRecords.length,
            data: vitalsRecords
        });
        
    } catch (error) {
        console.error('❌ Vitals retrieval error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to retrieve vitals.'
        });
    }
});

/**
 * ROUTE: GET /api/vitals/:id
 * Get specific vitals record by ID
 */
router.get('/:id', checkPermission('vitals', 'read'), async (req, res) => {
    try {
        const { id } = req.params;
        
        const vitals = await Vitals.findById(id)
            .populate('nurseId', 'name username')
            .populate('patientId', 'name username');
        
        if (!vitals) {
            return res.status(404).json({
                success: false,
                message: 'Vitals record not found.'
            });
        }
        
        // Check ownership for patients
        if (req.user.role === 'patient' && vitals.patientId._id.toString() !== req.user.userId.toString()) {
            return res.status(403).json({
                success: false,
                message: 'Access denied. You can only view your own vitals.'
            });
        }
        
        res.status(200).json({
            success: true,
            data: vitals
        });
        
    } catch (error) {
        console.error('❌ Vitals retrieval error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to retrieve vitals.'
        });
    }
});

/**
 * ROUTE: PUT /api/vitals/:id
 * Update vitals record (Nurse only)
 */
router.put('/:id', checkPermission('vitals', 'update'), async (req, res) => {
    try {
        const { id } = req.params;
        const { 
            bloodPressureSystolic,
            bloodPressureDiastolic,
            heartRate,
            temperature,
            respiratoryRate,
            oxygenSaturation,
            weight,
            notes 
        } = req.body;
        
        const vitals = await Vitals.findById(id);
        
        if (!vitals) {
            return res.status(404).json({
                success: false,
                message: 'Vitals record not found.'
            });
        }
        
        // Update fields if provided
        if (bloodPressureSystolic) vitals.bloodPressure.systolic = bloodPressureSystolic;
        if (bloodPressureDiastolic) vitals.bloodPressure.diastolic = bloodPressureDiastolic;
        if (heartRate) vitals.heartRate = heartRate;
        if (temperature !== undefined) vitals.temperature = temperature;
        if (respiratoryRate !== undefined) vitals.respiratoryRate = respiratoryRate;
        if (oxygenSaturation !== undefined) vitals.oxygenSaturation = oxygenSaturation;
        if (weight !== undefined) vitals.weight = weight;
        if (notes !== undefined) vitals.notes = notes;
        
        await vitals.save();
        
        console.log(`✅ Vitals updated: ${id}`);
        
        res.status(200).json({
            success: true,
            message: 'Vitals updated successfully.',
            data: vitals
        });
        
    } catch (error) {
        console.error('❌ Vitals update error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to update vitals.'
        });
    }
});

/**
 * ROUTE: GET /api/vitals/patient/:patientId/latest
 * Get latest vitals for quick view
 */
router.get('/patient/:patientId/latest',
    checkPermission('vitals', 'read'),
    checkOwnership(),
    async (req, res) => {
    try {
        const { patientId } = req.params;
        
        const latestVitals = await Vitals.findOne({ patientId })
            .populate('nurseId', 'name username')
            .sort({ recordedAt: -1 });
        
        if (!latestVitals) {
            return res.status(404).json({
                success: false,
                message: 'No vitals records found.'
            });
        }
        
        res.status(200).json({
            success: true,
            data: latestVitals
        });
        
    } catch (error) {
        console.error('❌ Latest vitals retrieval error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to retrieve latest vitals.'
        });
    }
});

module.exports = router;