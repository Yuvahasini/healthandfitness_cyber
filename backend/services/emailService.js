
// Sends OTP via email using Nodemailer

const nodemailer = require('nodemailer');

/**
 * Email Configuration
 * Uses Gmail SMTP (you can use any email service)
 */

// Create transporter
let transporter;

/**
 * Initialize Email Service
 * Call this on server startup
 */
function initializeEmailService() {
    try {
        // For Gmail:
        transporter = nodemailer.createTransport({
            service: 'gmail',
            auth: {
                user: process.env.EMAIL_USER,     // Your Gmail address
                pass: process.env.EMAIL_APP_PASSWORD  // Gmail App Password (NOT your regular password!)
            }
        });
        
        console.log('📧 Email service initialized');
        console.log(`   Using email: ${process.env.EMAIL_USER}`);
        
        // Verify connection
        transporter.verify((error, success) => {
            if (error) {
                console.error('❌ Email service error:', error.message);
                console.log('⚠️  OTPs will be shown in console instead');
            } else {
                console.log('✅ Email service ready to send OTPs');
            }
        });
        
    } catch (error) {
        console.error('❌ Failed to initialize email service:', error);
        console.log('⚠️  OTPs will be shown in console instead');
    }
}

/**
 * Send OTP Email
 * 
 * @param {string} recipientEmail - User's email address
 * @param {string} otp - 6-digit OTP code
 * @param {string} userName - User's name
 * @returns {Promise<boolean>} Success status
 */
async function sendOTPEmail(recipientEmail, otp, userName) {
    try {
        // Email options
        const mailOptions = {
            from: {
                name: 'Health & Fitness Vault',
                address: process.env.EMAIL_USER
            },
            to: recipientEmail,
            subject: '🔐 Your Login OTP - Health & Fitness Vault',
            html: `
                <!DOCTYPE html>
                <html>
                <head>
                    <style>
                        body {
                            font-family: Arial, sans-serif;
                            line-height: 1.6;
                            color: #333;
                        }
                        .container {
                            max-width: 600px;
                            margin: 0 auto;
                            padding: 20px;
                            background-color: #f9f9f9;
                        }
                        .header {
                            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                            color: white;
                            padding: 30px;
                            text-align: center;
                            border-radius: 10px 10px 0 0;
                        }
                        .content {
                            background: white;
                            padding: 30px;
                            border-radius: 0 0 10px 10px;
                        }
                        .otp-box {
                            background: #f0f0f0;
                            border: 2px dashed #667eea;
                            padding: 20px;
                            text-align: center;
                            margin: 20px 0;
                            border-radius: 8px;
                        }
                        .otp-code {
                            font-size: 32px;
                            font-weight: bold;
                            color: #667eea;
                            letter-spacing: 8px;
                            font-family: 'Courier New', monospace;
                        }
                        .warning {
                            background: #fff3cd;
                            border-left: 4px solid #ffc107;
                            padding: 15px;
                            margin: 20px 0;
                        }
                        .footer {
                            text-align: center;
                            color: #666;
                            font-size: 12px;
                            margin-top: 20px;
                        }
                    </style>
                </head>
                <body>
                    <div class="container">
                        <div class="header">
                            <h1>🏥 Health & Fitness Vault</h1>
                            <p>Secure Healthcare Management System</p>
                        </div>
                        
                        <div class="content">
                            <h2>Hello ${userName}!</h2>
                            <p>You requested to login to your account. Here is your One-Time Password (OTP):</p>
                            
                            <div class="otp-box">
                                <div class="otp-code">${otp}</div>
                                <p style="margin-top: 10px; color: #666;">Valid for 5 minutes</p>
                            </div>
                            
                            <p><strong>How to use:</strong></p>
                            <ol>
                                <li>Enter this OTP on the verification page</li>
                                <li>Complete your login</li>
                                <li>Access your dashboard</li>
                            </ol>
                            
                            <div class="warning">
                                <strong>⚠️ Security Notice:</strong><br>
                                • Never share this OTP with anyone<br>
                                • Our staff will never ask for your OTP<br>
                                • If you didn't request this, please ignore this email
                            </div>
                            
                            <p>This OTP will expire in <strong>5 minutes</strong> for your security.</p>
                            
                            <p>Best regards,<br>
                            <strong>Health & Fitness Vault Team</strong></p>
                        </div>
                        
                        <div class="footer">
                            <p>This is an automated email. Please do not reply.</p>
                            <p>&copy; 2026 Health & Fitness Vault. All rights reserved.</p>
                        </div>
                    </div>
                </body>
                </html>
            `,
            text: `
Hello ${userName}!

Your OTP for Health & Fitness Vault login is: ${otp}

This OTP is valid for 5 minutes.

Never share this OTP with anyone.

Best regards,
Health & Fitness Vault Team
            `
        };
        
        // Send email
        const info = await transporter.sendMail(mailOptions);
        
        console.log('✅ OTP email sent successfully');
        console.log(`   To: ${recipientEmail}`);
        console.log(`   Message ID: ${info.messageId}`);
        
        return true;
        
    } catch (error) {
        console.error('❌ Failed to send OTP email:', error.message);
        
        // Fallback: Show OTP in console
        console.log('⚠️  EMAIL FAILED - OTP for demonstration:');
        console.log(`   User: ${userName}`);
        console.log(`   Email: ${recipientEmail}`);
        console.log(`   OTP: ${otp}`);
        
        return false;
    }
}

/**
 * Send Welcome Email (optional)
 */
async function sendWelcomeEmail(recipientEmail, userName, role) {
    try {
        const mailOptions = {
            from: {
                name: 'Health & Fitness Vault',
                address: process.env.EMAIL_USER
            },
            to: recipientEmail,
            subject: '🎉 Welcome to Health & Fitness Vault!',
            html: `
                <!DOCTYPE html>
                <html>
                <head>
                    <style>
                        body { font-family: Arial, sans-serif; line-height: 1.6; color: #333; }
                        .container { max-width: 600px; margin: 0 auto; padding: 20px; }
                        .header { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 30px; text-align: center; border-radius: 10px; }
                        .content { background: white; padding: 30px; margin-top: 20px; border-radius: 10px; }
                    </style>
                </head>
                <body>
                    <div class="container">
                        <div class="header">
                            <h1>🏥 Welcome to Health & Fitness Vault!</h1>
                        </div>
                        <div class="content">
                            <h2>Hello ${userName}!</h2>
                            <p>Your account has been successfully created with the role of <strong>${role}</strong>.</p>
                            <p>You can now login and access your dashboard.</p>
                            <p><strong>Security Features:</strong></p>
                            <ul>
                                <li>🔐 Two-Factor Authentication (OTP)</li>
                                <li>🔒 AES-256 Encryption</li>
                                <li>🔑 RSA Digital Signatures</li>
                                <li>👥 Role-Based Access Control</li>
                            </ul>
                            <p>Thank you for joining us!</p>
                            <p>Best regards,<br><strong>Health & Fitness Vault Team</strong></p>
                        </div>
                    </div>
                </body>
                </html>
            `
        };
        
        await transporter.sendMail(mailOptions);
        console.log(`✅ Welcome email sent to ${recipientEmail}`);
        
    } catch (error) {
        console.error('❌ Failed to send welcome email:', error.message);
    }
}

module.exports = {
    initializeEmailService,
    sendOTPEmail,
    sendWelcomeEmail
};

