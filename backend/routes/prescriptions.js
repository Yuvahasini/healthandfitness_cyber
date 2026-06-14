// FIXED PRESCRIPTION ROUTES - Digital Signature Fixed

const express = require('express');
const router = express.Router();
const QRCode = require('qrcode');
const Prescription = require('../models/Prescription');
const User = require('../models/User');
const { authenticateToken } = require('../middleware/authMiddleware');
const { requireRole, checkPermission, checkOwnership } = require('../middleware/roleMiddleware');
const { encryptData, decryptData } = require('../security/encryption');
const { createPrescriptionSignature, verifyPrescriptionSignature } = require('../security/digitalSignature');
const { loadPrivateKey, loadPublicKey } = require('../services/keyStorageService');
const { decryptPrivateKey } = require('../security/encryption');

router.use(authenticateToken);

/**
 * CREATE PRESCRIPTION
 */
router.post('/', requireRole('doctor'), checkPermission('prescription', 'create'), async (req, res) => {
    try {
        const { patientId, medication, dosage, frequency, duration, instructions, validUntil } = req.body;
        
        if (!patientId || !medication) {
            return res.status(400).json({
                success: false,
                message: 'Patient ID and medication are required.'
            });
        }
        
        const doctor = await User.findById(req.user.userId);
        const patient = await User.findById(patientId);
        
        if (!doctor) {
            return res.status(404).json({
                success: false,
                message: 'Doctor not found.'
            });
        }

        // Load encrypted private key from file
        let privateKey;
        try {
            const keyData = loadPrivateKey(doctor._id.toString());
            console.log("🧪 JWT keyPass:", req.user.keyPass ? "EXISTS" : "MISSING");

            // Decrypt private key using password from JWT
            privateKey = decryptPrivateKey(
                keyData.encrypted,
                keyData.salt,
                keyData.iv,
                keyData.authTag,
                req.user.keyPass   // ✅ Password from JWT
            );
            console.log("🔓 Doctor private key decrypted successfully");

        } catch (keyError) {
            console.error('❌ Failed to load doctor private key:', keyError.message);
            return res.status(500).json({
                success: false,
                message: 'Doctor signature key not found.'
            });
        }

        if (!patient) {
            return res.status(404).json({
                success: false,
                message: 'Patient not found.'
            });
        }
        
        const prescriptionData = {
            medication: medication || '',
            dosage: dosage || '',
            frequency: frequency || '',
            duration: duration || '',
            instructions: instructions || '',
            prescribedBy: doctor.name,
            prescribedAt: new Date()
        };
        
        console.log('🔐 Encrypting prescription...');
        const { encryptedData, encryptedAESKey, iv } = encryptData(prescriptionData);
        
        console.log('✍️ Creating signature...');
        const { hash, signature } = createPrescriptionSignature(
            prescriptionData,
            privateKey
        );
        
        const prescription = new Prescription({
            patientId,
            doctorId: req.user.userId,
            encryptedData,
            encryptedAESKey,
            iv,
            digitalSignature: {
                hash,
                signature,
                signedBy: doctor._id,
                signedAt: new Date()
            },
            validUntil: validUntil || new Date(Date.now() + 30 * 24 * 60 * 60 * 1000)
        });
        
        await prescription.save();
        
        // Generate QR code
        console.log('📱 Generating QR code...');
        
        const qrText = `
PRESCRIPTION
ID: ${prescription._id}

PATIENT: ${patient.name}
DOCTOR: Dr. ${doctor.name}

MEDICATION: ${medication}
DOSAGE: ${dosage}
FREQUENCY: ${frequency}
DURATION: ${duration}

STATUS: Active
VALID UNTIL: ${new Date(validUntil || Date.now() + 30 * 24 * 60 * 60 * 1000).toLocaleDateString()}

Digitally Signed - Show at Pharmacy
`.trim();
        
        let qrCodeImage = null;
        try {
            qrCodeImage = await QRCode.toDataURL(qrText, {
                errorCorrectionLevel: 'M',
                width: 300,
                margin: 1
            });
            console.log('✅ QR code generated');
        } catch (qrError) {
            console.error('⚠️ QR failed:', qrError.message);
        }
        
        prescription.qrCode = {
            qrCodeImage: qrCodeImage,
            qrCodeData: qrText,
            generatedAt: new Date()
        };
        
        await prescription.save();
        
        console.log(`✅ Prescription created for ${patient.name}`);
        
        res.status(201).json({
            success: true,
            message: 'Prescription created successfully',
            data: {
                prescriptionId: prescription._id,
                patientId: prescription.patientId,
                qrCodeGenerated: !!qrCodeImage,
                validUntil: prescription.validUntil,
                createdAt: prescription.createdAt
            }
        });
        
    } catch (error) {
        console.error('❌ Error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to create prescription'
        });
    }
});

/**
 * GET PRESCRIPTIONS FOR PATIENT
 */
router.get('/patient/:patientId',
    checkPermission('prescription', 'read'),
    checkOwnership(),
    async (req, res) => {
    try {
        const { patientId } = req.params;
        
        const prescriptions = await Prescription.find({ patientId })
            .populate('doctorId', 'name username')
            .sort({ createdAt: -1 });
        
        if (prescriptions.length === 0) {
            return res.status(404).json({
                success: false,
                message: 'No prescriptions found'
            });
        }
        
        const prescriptionList = prescriptions.map(prescription => {
            return {
                id: prescription._id,
                patientId: prescription.patientId,
                doctor: {
                    name: prescription.doctorId.name,
                    username: prescription.doctorId.username
                },
                status: prescription.status,
                validUntil: prescription.validUntil,
                createdAt: prescription.createdAt,
                hasQRCode: !!(prescription.qrCode && prescription.qrCode.qrCodeImage),
                signatureValid: true // Will verify when viewing details
            };
        });
        
        res.status(200).json({
            success: true,
            count: prescriptionList.length,
            data: prescriptionList
        });
        
    } catch (error) {
        console.error('❌ Error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to retrieve prescriptions'
        });
    }
});

/**
 * GET QR CODE ONLY - FIXED: Verify signature with public key from file
 */
router.get('/:id/qr-only', checkPermission('prescription', 'read'), async (req, res) => {
    try {
        const { id } = req.params;
        
        const prescription = await Prescription.findById(id)
            .populate('doctorId', 'name')
            .populate('patientId', 'name');
        
        if (!prescription) {
            return res.status(404).json({
                success: false,
                message: 'Prescription not found'
            });
        }
        
        if (req.user.role === 'patient' && prescription.patientId._id.toString() !== req.user.userId.toString()) {
            return res.status(403).json({
                success: false,
                message: 'Access denied'
            });
        }
        
        // Verify signature BEFORE generating QR
        let signatureValid = false;
        try {
            const decryptedData = decryptData(
                prescription.encryptedData,
                prescription.encryptedAESKey,
                prescription.iv
            );
            
            // ✅ Load public key from file system
            const doctorPublicKey = loadPublicKey(prescription.doctorId._id.toString());
            
            signatureValid = verifyPrescriptionSignature(
                decryptedData,
                prescription.digitalSignature.signature,
                doctorPublicKey
            );
            
            console.log(`Signature verification: ${signatureValid ? 'VALID ✅' : 'INVALID ❌'}`);
        } catch (verifyError) {
            console.error('Signature verification error:', verifyError.message);
            signatureValid = false;
        }
        
        // Generate QR if missing
        if (!prescription.qrCode || !prescription.qrCode.qrCodeImage) {
            console.log('📱 Generating QR for old prescription...');
            
            try {
                const decryptedData = decryptData(
                    prescription.encryptedData,
                    prescription.encryptedAESKey,
                    prescription.iv
                );
                
                const qrText = `
PRESCRIPTION
ID: ${prescription._id}

PATIENT: ${prescription.patientId.name}
DOCTOR: Dr. ${prescription.doctorId.name}

MEDICATION: ${decryptedData.medication}
DOSAGE: ${decryptedData.dosage}
FREQUENCY: ${decryptedData.frequency}
DURATION: ${decryptedData.duration}

STATUS: ${prescription.status}
VALID UNTIL: ${new Date(prescription.validUntil).toLocaleDateString()}

Digitally Signed - Show at Pharmacy
`.trim();
                
                const qrCodeImage = await QRCode.toDataURL(qrText, {
                    errorCorrectionLevel: 'M',
                    width: 300,
                    margin: 1
                });
                
                prescription.qrCode = {
                    qrCodeImage: qrCodeImage,
                    qrCodeData: qrText,
                    generatedAt: new Date()
                };
                
                await prescription.save();
                console.log('✅ QR generated');
                
            } catch (qrError) {
                console.error('⚠️ QR generation failed:', qrError.message);
            }
        }
        
        res.status(200).json({
            success: true,
            data: {
                id: prescription._id,
                qrCode: prescription.qrCode || null,
                doctorName: prescription.doctorId.name,
                patientName: prescription.patientId.name,
                status: prescription.status,
                createdAt: prescription.createdAt,
                validUntil: prescription.validUntil,
                signatureValid: signatureValid // Send actual verification result
            }
        });
        
    } catch (error) {
        console.error('❌ Error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to retrieve QR code'
        });
    }
});

/**
 * GET FULL PRESCRIPTION DETAILS - FIXED: Verify signature with public key from file
 */
router.get('/:id', checkPermission('prescription', 'read'), async (req, res) => {
    try {
        const { id } = req.params;
        
        const prescription = await Prescription.findById(id)
            .populate('doctorId', 'name username')
            .populate('patientId', 'name username');
        
        if (!prescription) {
            return res.status(404).json({
                success: false,
                message: 'Prescription not found'
            });
        }
        
        if (req.user.role === 'patient' && prescription.patientId._id.toString() !== req.user.userId.toString()) {
            return res.status(403).json({
                success: false,
                message: 'Access denied'
            });
        }
        
        const decryptedData = decryptData(
            prescription.encryptedData,
            prescription.encryptedAESKey,
            prescription.iv
        );
        
        let isSignatureValid = false;
        try {
            // ✅ Load public key from file system
            const doctorPublicKey = loadPublicKey(prescription.doctorId._id.toString());
            
            isSignatureValid = verifyPrescriptionSignature(
                decryptedData,
                prescription.digitalSignature.signature,
                doctorPublicKey
            );
            console.log(`✅ Signature verified: ${isSignatureValid}`);
        } catch (verifyError) {
            console.error('❌ Signature verification failed:', verifyError.message);
            isSignatureValid = false;
        }
        
        res.status(200).json({
            success: true,
            data: {
                id: prescription._id,
                patient: prescription.patientId,
                doctor: prescription.doctorId,
                prescriptionData: decryptedData,
                digitalSignature: {
                    valid: isSignatureValid,
                    signedAt: prescription.digitalSignature.signedAt
                },
                qrCode: prescription.qrCode || null,
                status: prescription.status,
                validUntil: prescription.validUntil,
                createdAt: prescription.createdAt
            }
        });
        
    } catch (error) {
        console.error('❌ Error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to retrieve prescription'
        });
    }
});

/**
 * UPDATE STATUS
 */
router.put('/:id/status', requireRole('doctor'), async (req, res) => {
    try {
        const { id } = req.params;
        const { status } = req.body;
        
        if (!['active', 'completed', 'cancelled'].includes(status)) {
            return res.status(400).json({
                success: false,
                message: 'Invalid status'
            });
        }
        
        const prescription = await Prescription.findById(id);
        
        if (!prescription) {
            return res.status(404).json({
                success: false,
                message: 'Prescription not found'
            });
        }
        
        if (prescription.doctorId.toString() !== req.user.userId.toString()) {
            return res.status(403).json({
                success: false,
                message: 'Access denied'
            });
        }
        
        prescription.status = status;
        await prescription.save();
        
        res.status(200).json({
            success: true,
            message: 'Status updated',
            data: {
                prescriptionId: prescription._id,
                status: prescription.status
            }
        });
        
    } catch (error) {
        console.error('❌ Error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to update status'
        });
    }
});

module.exports = router;