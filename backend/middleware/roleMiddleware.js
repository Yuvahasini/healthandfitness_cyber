// SECURITY FEATURE #2: Authorization and Access Control
// Implements Access Control Matrix programmatically

/**
 * ACCESS CONTROL MATRIX
 * 
 * Role        | Medical Records | Prescriptions | Vitals  | Workout Plans
 * ------------|----------------|---------------|---------|---------------
 * Patient     | Read Own       | Read Own      | Read Own| Read Own
 * Doctor      | Create/Update  | Create/Update | Read    | Read
 * Nurse       | Read           | No Access     | Update  | No Access
 * Trainer     | No Access      | No Access     | Read    | Create/Update
 * 
 * POLICY JUSTIFICATIONS:
 * 
 * PATIENT:
 * - Can only view their own health data
 * - Cannot modify any records (data integrity)
 * - Privacy: Cannot see other patients' data
 * 
 * DOCTOR:
 * - Full access to medical records and prescriptions (primary care provider)
 * - Can read vitals for diagnosis
 * - Can read workout plans to ensure medical safety
 * - Cannot modify workout plans (trainer's domain)
 * 
 * NURSE:
 * - Can read medical records (for patient care coordination)
 * - Can update vitals (primary nursing responsibility)
 * - No prescription access (doctor-only privilege)
 * - No fitness data access (outside scope)
 * 
 * TRAINER:
 * - Can read vitals to adjust workout intensity
 * - Full access to workout plans (expertise domain)
 * - No medical data access (not medically qualified)
 * - HIPAA compliance: Fitness staff shouldn't access medical records
 */

/**
 * Check if user has required role(s)
 * Use this for route-level role restrictions
 * 
 * @param {string|array} allowedRoles - Single role or array of roles
 * @returns {function} Express middleware function
 */
function requireRole(allowedRoles) {
    return (req, res, next) => {
        // Ensure user is authenticated first
        if (!req.user) {
            return res.status(401).json({
                success: false,
                message: 'Authentication required.'
            });
        }
        
        // Convert single role to array for uniform handling
        const roles = Array.isArray(allowedRoles) ? allowedRoles : [allowedRoles];
        
        // Check if user's role is in allowed roles
        if (!roles.includes(req.user.role)) {
            console.log(`❌ Access denied: ${req.user.username} (${req.user.role}) attempted to access ${roles.join('/')} only route`);
            
            return res.status(403).json({
                success: false,
                message: `Access denied. This action requires ${roles.join(' or ')} role.`
            });
        }
        
        console.log(`✅ Role authorization passed: ${req.user.role}`);
        next();
    };
}

/**
 * Check specific permissions for resources
 * More granular than role-based checks
 * 
 * @param {string} resource - Resource type ('medical_record', 'prescription', etc.)
 * @param {string} action - Action type ('read', 'create', 'update', 'delete')
 */
function checkPermission(resource, action) {
    return (req, res, next) => {
        const { role } = req.user;
        
        // Define permission matrix
        const permissions = {
            // Medical Records permissions
            medical_record: {
                read: ['patient', 'doctor', 'nurse'],
                create: ['doctor'],
                update: ['doctor'],
                delete: ['doctor']
            },
            
            // Prescription permissions
            prescription: {
                read: ['patient', 'doctor'],
                create: ['doctor'],
                update: ['doctor'],
                delete: ['doctor']
            },
            
            // Vitals permissions
            vitals: {
                read: ['patient', 'doctor', 'nurse', 'trainer'],
                create: ['nurse'],
                update: ['nurse'],
                delete: ['nurse']
            },
            
            // Workout Plan permissions
            workout_plan: {
                read: ['patient', 'doctor', 'trainer'],
                create: ['trainer'],
                update: ['trainer'],
                delete: ['trainer']
            }
        };
        
        // Check if resource and action are defined
        if (!permissions[resource] || !permissions[resource][action]) {
            return res.status(400).json({
                success: false,
                message: 'Invalid permission check.'
            });
        }
        
        // Check if user's role has permission
        const allowedRoles = permissions[resource][action];
        
        if (!allowedRoles.includes(role)) {
            console.log(`❌ Permission denied: ${role} cannot ${action} ${resource}`);
            
            return res.status(403).json({
                success: false,
                message: `Access denied. You do not have permission to ${action} ${resource}.`
            });
        }
        
        console.log(`✅ Permission granted: ${role} can ${action} ${resource}`);
        next();
    };
}

/**
 * Ensure patient can only access their own data
 * Prevents patients from viewing other patients' records
 */
function checkOwnership(resourceField = 'patientId') {
    return async (req, res, next) => {
        const { role, userId } = req.user;
        
        // Only enforce ownership check for patients
        if (role !== 'patient') {
            return next();
        }
        
        // Check if accessing own data
        const requestedPatientId = req.params.patientId || req.body.patientId || req.query.patientId;
        
        if (requestedPatientId && requestedPatientId !== userId.toString()) {
            console.log(`❌ Ownership violation: Patient ${userId} attempted to access data of patient ${requestedPatientId}`);
            
            return res.status(403).json({
                success: false,
                message: 'Access denied. You can only access your own data.'
            });
        }
        
        next();
    };
}

/**
 * Log all access attempts for audit trail
 * Important for compliance and security monitoring
 */
function logAccess(req, res, next) {
    const timestamp = new Date().toISOString();
    const { username, role } = req.user || { username: 'anonymous', role: 'none' };
    const { method, originalUrl } = req;
    
    console.log(`[${timestamp}] ${username} (${role}) - ${method} ${originalUrl}`);
    
    next();
}

module.exports = {
    requireRole,
    checkPermission,
    checkOwnership,
    logAccess
};