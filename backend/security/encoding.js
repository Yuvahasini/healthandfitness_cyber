
// Security Feature #7: Base64 Encoding/Decoding
// Used for handling file uploads (medical reports, images)

/**
 * Encode data to Base64
 * Used for storing binary files (images, PDFs) in MongoDB
 * 
 * @param {Buffer|string} data - Data to encode
 * @returns {string} Base64-encoded string
 * 
 * SECURITY EXPLANATION:
 * - Base64 is NOT encryption (it's encoding for safe transport/storage)
 * - Converts binary data to ASCII text format
 * - Safe for storing in text-based databases
 * - Can be easily decoded (not for security, just for compatibility)
 * 
 * USE CASE:
 * - Patient uploads medical report (PDF/image)
 * - Convert to Base64 string
 * - Store in MongoDB
 * - Decode when retrieving for display
 */
function encodeToBase64(data) {
    try {
        let buffer;
        
        if (Buffer.isBuffer(data)) {
            buffer = data;
        } else if (typeof data === 'string') {
            buffer = Buffer.from(data, 'utf8');
        } else {
            throw new Error('Data must be Buffer or string');
        }
        
        const base64String = buffer.toString('base64');
        console.log('✅ Data encoded to Base64');
        
        return base64String;
    } catch (error) {
        console.error('❌ Base64 encoding failed:', error);
        throw error;
    }
}

/**
 * Decode Base64 string back to original data
 * 
 * @param {string} base64String - Base64-encoded string
 * @param {string} outputFormat - Output format ('buffer', 'utf8', 'binary')
 * @returns {Buffer|string} Decoded data
 */
function decodeFromBase64(base64String, outputFormat = 'buffer') {
    try {
        const buffer = Buffer.from(base64String, 'base64');
        
        if (outputFormat === 'buffer') {
            return buffer;
        } else if (outputFormat === 'utf8') {
            return buffer.toString('utf8');
        } else if (outputFormat === 'binary') {
            return buffer;
        } else {
            throw new Error('Invalid output format');
        }
    } catch (error) {
        console.error('❌ Base64 decoding failed:', error);
        throw error;
    }
}

/**
 * Encode file to Base64 for database storage
 * 
 * @param {Buffer} fileBuffer - File buffer from upload
 * @param {string} mimeType - MIME type of file (e.g., 'image/jpeg', 'application/pdf')
 * @returns {object} Base64 string and metadata
 */
function encodeFile(fileBuffer, mimeType) {
    try {
        const base64Data = encodeToBase64(fileBuffer);
        
        return {
            data: base64Data,
            mimeType: mimeType,
            size: fileBuffer.length,
            encodedAt: new Date()
        };
    } catch (error) {
        console.error('❌ File encoding failed:', error);
        throw error;
    }
}

/**
 * Decode file from Base64 for download/display
 * 
 * @param {string} base64Data - Base64-encoded file data
 * @returns {Buffer} Original file buffer
 */
function decodeFile(base64Data) {
    try {
        const fileBuffer = decodeFromBase64(base64Data, 'buffer');
        console.log('✅ File decoded from Base64');
        
        return fileBuffer;
    } catch (error) {
        console.error('❌ File decoding failed:', error);
        throw error;
    }
}

/**
 * Get data URL for displaying images in browser
 * 
 * @param {string} base64Data - Base64-encoded image
 * @param {string} mimeType - Image MIME type
 * @returns {string} Data URL (can be used in <img> src)
 */
function getDataURL(base64Data, mimeType) {
    return `data:${mimeType};base64,${base64Data}`;
}

module.exports = {
    encodeToBase64,
    decodeFromBase64,
    encodeFile,
    decodeFile,
    getDataURL
};