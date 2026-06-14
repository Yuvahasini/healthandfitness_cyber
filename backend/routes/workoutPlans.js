
// SECURITY FEATURE #4: Encrypted Workout Plans
// SECURITY FEATURE #2: RBAC - Trainer can create/update

const express = require('express');
const router = express.Router();
const WorkoutPlan = require('../models/WorkoutPlan');
const { authenticateToken } = require('../middleware/authMiddleware');
const { requireRole, checkPermission, checkOwnership } = require('../middleware/roleMiddleware');
const { encryptData, decryptData } = require('../security/encryption');

// All routes require authentication
router.use(authenticateToken);

/**
 * ROUTE: POST /api/workout-plans
 * Create new workout plan (Trainer only)
 * RBAC: Only fitness trainers can create workout plans
 */
router.post('/', requireRole('trainer'), checkPermission('workout_plan', 'create'), async (req, res) => {
    try {
        const { 
            patientId, 
            planName, 
            duration,
            workoutDetails,
            goals,
            notes,
            startsOn,
            endsOn
        } = req.body;
        
        if (!patientId || !planName || !workoutDetails) {
            return res.status(400).json({
                success: false,
                message: 'Patient ID, plan name, and workout details are required.'
            });
        }
        
        // Prepare workout data for encryption
        const workoutData = {
            workoutDetails: workoutDetails || '',
            goals: goals || '',
            notes: notes || '',
            createdBy: req.user.name,
            createdAt: new Date()
        };
        
        console.log('🔐 Encrypting workout plan data...');
        
        // SECURITY: Encrypt workout data with hybrid RSA+AES
        const { encryptedData, encryptedAESKey, iv } = encryptData(workoutData);
        
        // Create workout plan
        const workoutPlan = new WorkoutPlan({
            patientId,
            trainerId: req.user.userId,
            encryptedData,
            encryptedAESKey,
            iv,
            planName,
            duration,
            startsOn,
            endsOn
        });
        
        await workoutPlan.save();
        
        console.log(`✅ Workout plan created and encrypted for patient: ${patientId}`);
        
        res.status(201).json({
            success: true,
            message: 'Workout plan created successfully.',
            data: {
                planId: workoutPlan._id,
                patientId: workoutPlan.patientId,
                planName: workoutPlan.planName,
                createdAt: workoutPlan.createdAt
            }
        });
        
    } catch (error) {
        console.error('❌ Workout plan creation error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to create workout plan.'
        });
    }
});

/**
 * ROUTE: GET /api/workout-plans/patient/:patientId
 * Get all workout plans for a patient
 * RBAC: Patient (own), Doctor, Trainer can read
 */
router.get('/patient/:patientId',
    checkPermission('workout_plan', 'read'),
    checkOwnership(),
    async (req, res) => {
    try {
        const { patientId } = req.params;
        
        // Find all workout plans for patient
        const plans = await WorkoutPlan.find({ patientId })
            .populate('trainerId', 'name username')
            .sort({ createdAt: -1 });
        
        if (plans.length === 0) {
            return res.status(404).json({
                success: false,
                message: 'No workout plans found.'
            });
        }
        
        console.log(`🔓 Decrypting ${plans.length} workout plans...`);
        
        // Decrypt each plan
        const decryptedPlans = plans.map(plan => {
            try {
                const decryptedData = decryptData(
                    plan.encryptedData,
                    plan.encryptedAESKey,
                    plan.iv
                );
                
                return {
                    id: plan._id,
                    patientId: plan.patientId,
                    trainer: plan.trainerId,
                    planName: plan.planName,
                    duration: plan.duration,
                    data: decryptedData,
                    status: plan.status,
                    startsOn: plan.startsOn,
                    endsOn: plan.endsOn,
                    createdAt: plan.createdAt
                };
            } catch (err) {
                console.error('❌ Decryption failed for workout plan:', plan._id);
                return null;
            }
        }).filter(p => p !== null);
        
        res.status(200).json({
            success: true,
            count: decryptedPlans.length,
            data: decryptedPlans
        });
        
    } catch (error) {
        console.error('❌ Workout plans retrieval error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to retrieve workout plans.'
        });
    }
});

/**
 * ROUTE: GET /api/workout-plans/:id
 * Get specific workout plan by ID
 */
router.get('/:id', checkPermission('workout_plan', 'read'), async (req, res) => {
    try {
        const { id } = req.params;
        
        const plan = await WorkoutPlan.findById(id)
            .populate('trainerId', 'name username')
            .populate('patientId', 'name username');
        
        if (!plan) {
            return res.status(404).json({
                success: false,
                message: 'Workout plan not found.'
            });
        }
        
        // Check ownership for patients
        if (req.user.role === 'patient' && plan.patientId._id.toString() !== req.user.userId.toString()) {
            return res.status(403).json({
                success: false,
                message: 'Access denied. You can only view your own workout plans.'
            });
        }
        
        console.log('🔓 Decrypting workout plan...');
        
        // Decrypt data
        const decryptedData = decryptData(
            plan.encryptedData,
            plan.encryptedAESKey,
            plan.iv
        );
        
        res.status(200).json({
            success: true,
            data: {
                id: plan._id,
                patient: plan.patientId,
                trainer: plan.trainerId,
                planName: plan.planName,
                duration: plan.duration,
                workoutData: decryptedData,
                status: plan.status,
                startsOn: plan.startsOn,
                endsOn: plan.endsOn,
                createdAt: plan.createdAt,
                updatedAt: plan.updatedAt
            }
        });
        
    } catch (error) {
        console.error('❌ Workout plan retrieval error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to retrieve workout plan.'
        });
    }
});

/**
 * ROUTE: PUT /api/workout-plans/:id
 * Update workout plan (Trainer only)
 */
router.put('/:id', requireRole('trainer'), checkPermission('workout_plan', 'update'), async (req, res) => {
    try {
        const { id } = req.params;
        const { planName, duration, workoutDetails, goals, notes, status, startsOn, endsOn } = req.body;
        
        const plan = await WorkoutPlan.findById(id);
        
        if (!plan) {
            return res.status(404).json({
                success: false,
                message: 'Workout plan not found.'
            });
        }
        
        // Only the creating trainer can update
        if (plan.trainerId.toString() !== req.user.userId.toString()) {
            return res.status(403).json({
                success: false,
                message: 'Access denied. Only the creating trainer can update this plan.'
            });
        }
        
        // Prepare updated data
        const updatedData = {
            workoutDetails: workoutDetails || '',
            goals: goals || '',
            notes: notes || '',
            updatedBy: req.user.name,
            updatedAt: new Date()
        };
        
        console.log('🔐 Encrypting updated workout plan...');
        
        // Re-encrypt with new data
        const { encryptedData, encryptedAESKey, iv } = encryptData(updatedData);
        
        plan.encryptedData = encryptedData;
        plan.encryptedAESKey = encryptedAESKey;
        plan.iv = iv;
        
        if (planName) plan.planName = planName;
        if (duration) plan.duration = duration;
        if (status) plan.status = status;
        if (startsOn) plan.startsOn = startsOn;
        if (endsOn) plan.endsOn = endsOn;
        
        plan.updatedAt = new Date();
        
        await plan.save();
        
        console.log(`✅ Workout plan updated: ${id}`);
        
        res.status(200).json({
            success: true,
            message: 'Workout plan updated successfully.',
            data: {
                planId: plan._id,
                planName: plan.planName,
                updatedAt: plan.updatedAt
            }
        });
        
    } catch (error) {
        console.error('❌ Workout plan update error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to update workout plan.'
        });
    }
});

/**
 * ROUTE: DELETE /api/workout-plans/:id
 * Delete workout plan (Trainer only)
 */
router.delete('/:id', requireRole('trainer'), checkPermission('workout_plan', 'delete'), async (req, res) => {
    try {
        const { id } = req.params;
        
        const plan = await WorkoutPlan.findById(id);
        
        if (!plan) {
            return res.status(404).json({
                success: false,
                message: 'Workout plan not found.'
            });
        }
        
        // Only the creating trainer can delete
        if (plan.trainerId.toString() !== req.user.userId.toString()) {
            return res.status(403).json({
                success: false,
                message: 'Access denied. Only the creating trainer can delete this plan.'
            });
        }
        
        await plan.deleteOne();
        
        console.log(`✅ Workout plan deleted: ${id}`);
        
        res.status(200).json({
            success: true,
            message: 'Workout plan deleted successfully.'
        });
        
    } catch (error) {
        console.error('❌ Workout plan deletion error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to delete workout plan.'
        });
    }
});

module.exports = router;