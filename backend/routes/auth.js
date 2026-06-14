
// SECURITY FEATURE #1: NIST SP 800-63-2 Authentication Model
// Implements: Registration, Login (Single-Factor), MFA (OTP), Session Management

const express = require('express');
const router = express.Router();
const User = require('../models/User');
const { hashPassword, verifyPassword } = require('../security/hashing');
const { generateToken } = require('../middleware/authMiddleware');
const { generateUserKeyPair } = require('../security/keyExchange');
const { savePublicKey, savePrivateKey } = require('../services/keyStorageService');
const { encryptPrivateKey } = require('../security/privateKeyEncryption');
const { sendOTPEmail, sendWelcomeEmail } = require('../services/emailService');
const crypto = require('crypto');

/**
 * ROUTE: POST /api/auth/register
 * SECURITY FEATURE #1: User Registration with Password Hashing
 * SECURITY FEATURE #5: Password stored as bcrypt hash with salt
 */
router.post('/register', async (req, res) => {
    try {
        const { name, username, email, password, role } = req.body;
        
        // Validation
        if (!name || !username || !email || !password || !role) {
            return res.status(400).json({
                success: false,
                message: 'All fields are required.'
            });
        }
        
        // Password strength validation
        const passwordRegex = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&#])[A-Za-z\d@$!%*?&#]{8,}$/;
        
        if (!passwordRegex.test(password)) {
            return res.status(400).json({
                success: false,
                message: 'Password must be at least 8 characters long and contain: uppercase letter, lowercase letter, number, and special character (@$!%*?&#).'
            });
        }
        
        // Username validation
        const usernameRegex = /^[a-zA-Z0-9_]{3,20}$/;
        if (!usernameRegex.test(username)) {
            return res.status(400).json({
                success: false,
                message: 'Username must be 3-20 characters long and contain only letters, numbers, and underscores.'
            });
        }
        
        // Email validation
        const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
        if (!emailRegex.test(email)) {
            return res.status(400).json({
                success: false,
                message: 'Please enter a valid email address.'
            });
        }
        
        // Check if user already exists
        const existingUser = await User.findOne({
            $or: [{ username }, { email }]
        });
        
        if (existingUser) {
            return res.status(409).json({
                success: false,
                message: 'Username or email already exists.'
            });
        }
        
        // Validate role
        const validRoles = ['patient', 'doctor', 'nurse', 'trainer'];
        if (!validRoles.includes(role.toLowerCase())) {
            return res.status(400).json({
                success: false,
                message: 'Invalid role. Must be patient, doctor, nurse, or trainer.'
            });
        }
        
        // SECURITY STEP 1: Hash password with bcrypt
        console.log('🔐 Hashing password with bcrypt...');
        const passwordHash = await hashPassword(password);
        
        // SECURITY STEP 2: Generate RSA key pair
        console.log('🔑 Generating RSA key pair for user...');
        const { publicKey, privateKey } = generateUserKeyPair();
        
        // SECURITY STEP 3: Encrypt private key with user's password
        console.log('🔐 Encrypting private key with password...');
        const { 
            encryptedPrivateKey, 
            salt, 
            iv, 
            authTag 
        } = encryptPrivateKey(privateKey, password);
        
        // Create new user (without keys in DB)
        const newUser = new User({
            name,
            username: username.toLowerCase(),
            email: email.toLowerCase(),
            passwordHash,
            role: role.toLowerCase()
        });
        
        await newUser.save();
        
        // STEP 4: Save keys to PEM files
        console.log('💾 Saving keys to PEM files...');
        
        savePublicKey(newUser._id.toString(), publicKey, {
            role: role,
            name: name,
            username: username
        });
        
        savePrivateKey(newUser._id.toString(), encryptedPrivateKey, {
            salt: salt,
            iv: iv,
            authTag: authTag
        }, {
            role: role,
            name: name,
            username: username
        });
        
        console.log(`✅ User registered successfully: ${username} (${role})`);
console.log(`✅ Keys saved to files for user: ${newUser._id}`);

// Send success response FIRST (before email)
res.status(201).json({
    success: true,
    message: 'Registration successful! Please login.',
    data: {
        username: newUser.username,
        email: newUser.email,
        role: newUser.role
    }
});

// STEP 5: Send welcome email AFTER response (fire and forget)
sendWelcomeEmail(email, name, role)
    .then(() => console.log(`✅ Welcome email sent to ${email}`))
    .catch(emailError => console.log('⚠️  Welcome email failed, but registration successful'));
    } catch (error) {
        console.error('❌ Registration error:', error);
        res.status(500).json({
            success: false,
            message: 'Registration failed. Please try again.'
        });
    }
});

/**
 * ROUTE: POST /api/auth/login
 * SECURITY FEATURE #1: Single-Factor Authentication (Username + Password)
 * Step 1 of 2-Factor Authentication
 */
router.post('/login', async (req, res) => {
    try {
        const { username, password } = req.body;
        
        // Validation
        if (!username || !password) {
            return res.status(400).json({
                success: false,
                message: 'Username and password are required.'
            });
        }
        
        // Find user by username - ✅ EXPLICITLY SELECT tempKeyPass
        const user = await User.findOne({ 
            username: username.toLowerCase() 
        }).select('+tempKeyPass');
        
        if (!user) {
            return res.status(401).json({
                success: false,
                message: 'Invalid username or password.'
            });
        }
        
        // Check if account is active
        if (!user.isActive) {
            return res.status(403).json({
                success: false,
                message: 'Account is deactivated. Contact administrator.'
            });
        }
        
        // SECURITY STEP: Verify password
        console.log('🔐 Verifying password...');
        const isPasswordValid = await verifyPassword(password, user.passwordHash);
        
        if (!isPasswordValid) {
            return res.status(401).json({
                success: false,
                message: 'Invalid username or password.'
            });
        }
        
        console.log(`✅ Password verified for user: ${username}`);
        
        // Store password temporarily for JWT token (will be cleared after OTP verification)
        // This is needed to decrypt private keys later
        user.tempKeyPass = password;
        
        // Generate OTP
        const otp = crypto.randomInt(100000, 999999).toString();
        const otpExpiresAt = new Date(Date.now() + 5 * 60 * 1000); // 5 minutes
        
        user.otp = {
            code: otp,
            expiresAt: otpExpiresAt,
            verified: false
        };
        
        await user.save();
        
        console.log(`📧 Sending OTP to ${user.email}...`);
        
        // Send OTP via email
        try {
            await sendOTPEmail(user.email, otp, user.name);
            console.log(`✅ OTP sent successfully to ${user.email}`);
            
            res.status(200).json({
                success: true,
                message: `OTP sent to your email: ${user.email}`,
                data: {
                    username: user.username,
                    email: user.email,
                    otpSentTo: user.email
                }
            });
            
        } catch (emailError) {
            // FALLBACK: Show in console if email fails
            console.error('❌ Email service unavailable:', emailError.message);
            console.log(`⚠️  FALLBACK - OTP for ${username}: ${otp}`);
            
            res.status(200).json({
                success: true,
                message: 'Password verified. Check console for OTP (email service temporarily unavailable).',
                data: {
                    username: user.username,
                    email: user.email,
                    otpSentTo: user.email,
                    _demoOTP: otp  // Only shown when email fails
                }
            });
        }
        
    } catch (error) {
        console.error('❌ Login error:', error);
        res.status(500).json({
            success: false,
            message: 'Login failed. Please try again.'
        });
    }
});

/**
 * ROUTE: POST /api/auth/verify-otp
 * SECURITY FEATURE #1: Multi-Factor Authentication (OTP Verification)
 * Step 2 of 2-Factor Authentication
 */
router.post('/verify-otp', async (req, res) => {
    try {
        const { username, otp } = req.body;
        
        // Validation
        if (!username || !otp) {
            return res.status(400).json({
                success: false,
                message: 'Username and OTP are required.'
            });
        }
        
        // Find user - ✅ EXPLICITLY SELECT tempKeyPass
        const user = await User.findOne({ 
            username: username.toLowerCase() 
        }).select('+tempKeyPass');
        
        if (!user) {
            return res.status(401).json({
                success: false,
                message: 'Invalid request.'
            });
        }
        
        // Check if OTP exists
        if (!user.otp || !user.otp.code) {
            return res.status(400).json({
                success: false,
                message: 'No OTP found. Please login again.'
            });
        }
        
        // Check if OTP is expired
        if (new Date() > user.otp.expiresAt) {
            return res.status(401).json({
                success: false,
                message: 'OTP expired. Please login again.'
            });
        }
        
        // Verify OTP
        if (user.otp.code !== otp) {
            return res.status(401).json({
                success: false,
                message: 'Invalid OTP. Please try again.'
            });
        }
        
        console.log(`✅ OTP verified for user: ${username}`);
        
        // Mark OTP as verified
        user.otp.verified = true;
        user.lastLogin = new Date();
        
        // Generate JWT with keyPass (password stored temporarily)
        const token = generateToken({
            userId: user._id,
            username: user.username,
            role: user.role,
            keyPass: user.tempKeyPass  // Include password in JWT for private key decryption
        });
        
        // Clear sensitive data
        user.otp.code = null;
        user.otp.expiresAt = null;
        user.tempKeyPass = null;  // Remove from database
        
        await user.save();
        
        console.log(`✅ User logged in successfully: ${username} (${user.role})`);
        
        res.status(200).json({
            success: true,
            message: 'Login successful!',
            data: {
                token,
                user: {
                    id: user._id,
                    username: user.username,
                    name: user.name,
                    email: user.email,
                    role: user.role
                }
            }
        });
        
    } catch (error) {
        console.error('❌ OTP verification error:', error);
        res.status(500).json({
            success: false,
            message: 'OTP verification failed. Please try again.'
        });
    }
});

/**
 * ROUTE: POST /api/auth/resend-otp
 * Resend OTP if expired or not received
 */
router.post('/resend-otp', async (req, res) => {
    try {
        const { username } = req.body;
        
        const user = await User.findOne({ username: username.toLowerCase() });
        
        if (!user) {
            return res.status(404).json({
                success: false,
                message: 'User not found.'
            });
        }
        
        // Generate new OTP
        const otp = crypto.randomInt(100000, 999999).toString();
        const otpExpiresAt = new Date(Date.now() + 5 * 60 * 1000);
        
        user.otp = {
            code: otp,
            expiresAt: otpExpiresAt,
            verified: false
        };
        
        await user.save();
        
        console.log(`📧 Sending new OTP to ${user.email}...`);
        
        // Send OTP via email
        try {
            await sendOTPEmail(user.email, otp, user.name);
            console.log(`✅ New OTP sent successfully to ${user.email}`);
            
            res.status(200).json({
                success: true,
                message: `New OTP sent to your email: ${user.email}`,
                data: {
                    otpSentTo: user.email
                }
            });
            
        } catch (emailError) {
            // FALLBACK: Show in console if email fails
            console.error('❌ Email service unavailable:', emailError.message);
            console.log(`⚠️  FALLBACK - New OTP for ${username}: ${otp}`);
            
            res.status(200).json({
                success: true,
                message: 'New OTP generated. Check console (email service temporarily unavailable).',
                data: {
                    otpSentTo: user.email,
                    _demoOTP: otp  // Only shown when email fails
                }
            });
        }
        
    } catch (error) {
        console.error('❌ Resend OTP error:', error);
        res.status(500).json({
            success: false,
            message: 'Failed to resend OTP.'
        });
    }
});

module.exports = router;