// SECURITY FEATURE #1: Session Management with JWT
// NIST SP 800-63-2 Compliant Authentication

const jwt = require('jsonwebtoken');
const User = require('../models/User');

/**
 * Verify JWT Token and Authenticate User
 * Applied to all protected routes
 * 
 * SECURITY EXPLANATION:
 * - JWT (JSON Web Token) maintains secure sessions
 * - Token contains user ID and role (signed by server)
 * - Cannot be tampered with (cryptographic signature)
 * - Stateless authentication (no server-side session storage needed)
 * 
 * WORKFLOW:
 * 1. User logs in successfully (username + password + OTP)
 * 2. Server generates JWT token
 * 3. Token sent to client (stored in cookie/localStorage)
 * 4. Client includes token in every request
 * 5. Middleware verifies token before allowing access
 */
async function authenticateToken(req, res, next) {
    try {
        // Extract token from Authorization header
        // Format: "Bearer <token>"
        const authHeader = req.headers['authorization'];
        const token = authHeader && authHeader.split(' ')[1];
        
        if (!token) {
            return res.status(401).json({
                success: false,
                message: 'Access denied. No authentication token provided.'
            });
        }
        
        // Verify token signature and decode payload
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        req.user = decoded;

        
        // Fetch user from database
        const user = await User.findById(decoded.userId);
        
        if (!user || !user.isActive) {
            return res.status(401).json({
                success: false,
                message: 'Invalid token or user account inactive.'
            });
        }
        
        // Attach user info to request object for use in routes
        req.user = {
    userId: user._id,
    username: user.username,
    role: user.role,
    name: user.name,
    publicKey: user.publicKey,
    keyPass: decoded.keyPass   // ✅ KEEP KEY FOR PRIVATE KEY DECRYPTION
};

        
        console.log(`✅ User authenticated: ${user.username} (${user.role})`);
        
        // Proceed to next middleware or route handler
        next();
        
    } catch (error) {
        if (error.name === 'TokenExpiredError') {
            return res.status(401).json({
                success: false,
                message: 'Session expired. Please login again.'
            });
        }
        
        if (error.name === 'JsonWebTokenError') {
            return res.status(403).json({
                success: false,
                message: 'Invalid authentication token.'
            });
        }
        
        console.error('❌ Authentication error:', error);
        return res.status(500).json({
            success: false,
            message: 'Authentication failed.'
        });
    }
}

/**
 * Generate JWT Token after successful authentication
 * 
 * @param {object} user - User object from database
 * @returns {string} JWT token
 */
function generateToken(user) {
    const payload = {
        userId: user.userId || user._id,
        username: user.username,
        role: user.role,
        keyPass: user.keyPass || null   // ✅ ADD THIS
    };
    
    const token = jwt.sign(payload, process.env.JWT_SECRET, {
        expiresIn: '24h'
    });
    
    console.log(`✅ JWT token generated for user: ${user.username}`);
    
    return token;
}

  

/**
 * Optional: Refresh token for extended sessions
 */
function generateRefreshToken(user) {
    const payload = {
        userId: user._id,
        type: 'refresh'
    };
    
    return jwt.sign(payload, process.env.JWT_SECRET, {
        expiresIn: '7d' // Refresh token valid for 7 days
    });
}

module.exports = {
    authenticateToken,
    generateToken,
    generateRefreshToken
};