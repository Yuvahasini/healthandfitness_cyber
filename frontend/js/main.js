
// Health & Fitness Vault - Client-Side Logic

// API Configuration
const API_URL = 'http://localhost:5000/api';

/**
 * Get authentication token from localStorage
 */
function getToken() {
    return localStorage.getItem('token');
}

/**
 * Get current user from localStorage
 */
function getUser() {
    const userStr = localStorage.getItem('user');
    return userStr ? JSON.parse(userStr) : null;
}

/**
 * Make authenticated API request
 * Automatically includes JWT token in Authorization header
 */

async function fetchWithAuth(endpoint, options = {}) {
    const token = localStorage.getItem('token');

    if (!token) {
        alert("Session expired. Please login again.");
        window.location.href = "login.html";
        return;
    }

    return fetch(`${API_URL}${endpoint}`, {
        ...options,
        headers: {
            'Content-Type': 'application/json',
            'Authorization': `Bearer ${token}`,
            ...(options.headers || {})
        }
    });
}


/**
 * Check if user is authenticated and has correct role
 */
function checkAuth(requiredRole = null) {
    const token = getToken();
    const user = getUser();
    
    if (!token || !user) {
        window.location.href = 'login.html';
        return false;
    }
    
    // Check if user has required role
    if (requiredRole && user.role !== requiredRole) {
        alert(`Access denied. This page is for ${requiredRole}s only.`);
        window.location.href = `${user.role}.html`;
        return false;
    }
    
    return true;
}

/**
 * Logout function
 * Clears authentication data and redirects to login
 */
function logout() {
    if (confirm('Are you sure you want to logout?')) {
        localStorage.removeItem('token');
        localStorage.removeItem('user');
        sessionStorage.clear();
        window.location.href = 'login.html';
    }
}

/**
 * Format date for display
 */
function formatDate(dateString) {
    const date = new Date(dateString);
    return date.toLocaleDateString('en-US', {
        year: 'numeric',
        month: 'long',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit'
    });
}

/**
 * Show loading indicator
 */
function showLoading(elementId) {
    const element = document.getElementById(elementId);
    if (element) {
        element.innerHTML = '<div class="loading">Loading...</div>';
    }
}

/**
 * Show error message
 */
function showError(elementId, message) {
    const element = document.getElementById(elementId);
    if (element) {
        element.innerHTML = `<div class="error">${message}</div>`;
    }
}

/**
 * Display success message
 */
function showSuccess(message) {
    alert(message);
}

/**
 * Validate form fields
 */
function validateForm(formId) {
    const form = document.getElementById(formId);
    if (!form) return false;
    
    const inputs = form.querySelectorAll('input[required], select[required]');
    
    for (let input of inputs) {
        if (!input.value.trim()) {
            alert(`Please fill in ${input.name || 'all required fields'}`);
            input.focus();
            return false;
        }
    }
    
    return true;
}

/**
 * Validate email format
 */
function validateEmail(email) {
    const re = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    return re.test(email);
}

/**
 * Validate password strength
 */
function validatePassword(password) {
    if (password.length < 8) {
        return { valid: false, message: 'Password must be at least 8 characters long' };
    }
    if (!/[A-Z]/.test(password)) {
        return { valid: false, message: 'Password must contain at least one uppercase letter' };
    }
    if (!/[a-z]/.test(password)) {
        return { valid: false, message: 'Password must contain at least one lowercase letter' };
    }
    if (!/[0-9]/.test(password)) {
        return { valid: false, message: 'Password must contain at least one number' };
    }
    return { valid: true };
}

/**
 * Handle API errors
 */
function handleAPIError(error, defaultMessage = 'An error occurred') {
    console.error('API Error:', error);
    
    if (error.response) {
        // Server responded with error
        return error.response.message || defaultMessage;
    } else if (error.request) {
        // Request made but no response
        return 'Network error. Please check your connection.';
    } else {
        // Something else happened
        return error.message || defaultMessage;
    }
}

/**
 * Initialize page - call on page load
 */
document.addEventListener('DOMContentLoaded', () => {
    console.log('🏥 Health & Fitness Vault - Frontend Loaded');
    console.log('🔐 Security Features Active');
});

// Export functions for use in other scripts
if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
        API_URL,
        getToken,
        getUser,
        fetchWithAuth,
        checkAuth,
        logout,
        formatDate,
        showLoading,
        showError,
        showSuccess,
        validateForm,
        validateEmail,
        validatePassword,
        handleAPIError
    };
}