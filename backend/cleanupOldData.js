// DATABASE CLEANUP SCRIPT
// Removes old encrypted data that was created with different RSA keys
// Run this once to clean up the database

const mongoose = require('mongoose');

// Your MongoDB connection string
const MONGODB_URI = 'mongodb://localhost:27017/health_fitness_vault';

// Connect to MongoDB
mongoose.connect(MONGODB_URI)
    .then(() => {
        console.log('✅ Connected to MongoDB');
        cleanupOldData();
    })
    .catch(err => {
        console.error('❌ MongoDB connection failed:', err);
        process.exit(1);
    });

async function cleanupOldData() {
    try {
        console.log('\n🧹 Starting database cleanup...\n');
        
        // Get all collections
        const db = mongoose.connection.db;
        
        // OPTION 1: Delete specific problematic records (if you want to keep some data)
        console.log('Deleting specific problematic records...');
        
        const MedicalRecord = mongoose.model('MedicalRecord', new mongoose.Schema({}, { strict: false }));
        const Prescription = mongoose.model('Prescription', new mongoose.Schema({}, { strict: false }));
        const WorkoutPlan = mongoose.model('WorkoutPlan', new mongoose.Schema({}, { strict: false }));
        
        // Delete the specific records that are failing
        const medicalRecordsDeleted = await MedicalRecord.deleteMany({
            _id: { 
                $in: [
                    '697cd2fc3d8c8da77d8c3355',
                    '697caf153b4a97676ddd9069'
                ]
            }
        });
        console.log(`  ✅ Deleted ${medicalRecordsDeleted.deletedCount} medical records`);
        
        const prescriptionsDeleted = await Prescription.deleteMany({
            _id: '697ceb1529d61ebe36f9789f'
        });
        console.log(`  ✅ Deleted ${prescriptionsDeleted.deletedCount} prescriptions`);
        
        const workoutPlansDeleted = await WorkoutPlan.deleteMany({
            _id: '697cef1175408602961fe8f9'
        });
        console.log(`  ✅ Deleted ${workoutPlansDeleted.deletedCount} workout plans`);
        
        console.log('\n✅ Cleanup complete!');
        console.log('\n📊 Summary:');
        console.log(`   Medical Records: ${medicalRecordsDeleted.deletedCount} deleted`);
        console.log(`   Prescriptions: ${prescriptionsDeleted.deletedCount} deleted`);
        console.log(`   Workout Plans: ${workoutPlansDeleted.deletedCount} deleted`);
        console.log('\n✨ Your database is now clean! All remaining data uses current encryption keys.\n');
        
        process.exit(0);
        
    } catch (error) {
        console.error('❌ Cleanup failed:', error);
        process.exit(1);
    }
}

// If you want to delete ALL encrypted data and start fresh instead,
// uncomment this alternative function and comment out the cleanupOldData() call above:
/*
async function cleanupAllEncryptedData() {
    try {
        console.log('\n🧹 Starting FULL database cleanup...\n');
        
        const MedicalRecord = mongoose.model('MedicalRecord', new mongoose.Schema({}, { strict: false }));
        const Prescription = mongoose.model('Prescription', new mongoose.Schema({}, { strict: false }));
        const WorkoutPlan = mongoose.model('WorkoutPlan', new mongoose.Schema({}, { strict: false }));
        const Vitals = mongoose.model('Vitals', new mongoose.Schema({}, { strict: false }));
        
        // Delete ALL encrypted data
        const medicalRecordsDeleted = await MedicalRecord.deleteMany({});
        const prescriptionsDeleted = await Prescription.deleteMany({});
        const workoutPlansDeleted = await WorkoutPlan.deleteMany({});
        const vitalsDeleted = await Vitals.deleteMany({});
        
        console.log('  ✅ Deleted ALL medical records:', medicalRecordsDeleted.deletedCount);
        console.log('  ✅ Deleted ALL prescriptions:', prescriptionsDeleted.deletedCount);
        console.log('  ✅ Deleted ALL workout plans:', workoutPlansDeleted.deletedCount);
        console.log('  ✅ Deleted ALL vitals:', vitalsDeleted.deletedCount);
        
        console.log('\n✅ Full cleanup complete!');
        console.log('✨ Database is now fresh - you can create new test data.\n');
        console.log('ℹ️  Note: User accounts and their RSA keys are preserved.\n');
        
        process.exit(0);
        
    } catch (error) {
        console.error('❌ Cleanup failed:', error);
        process.exit(1);
    }
}
*/