Health and Fitness Vault – How to Run the Project

This guide explains how to set up and run the Health and Fitness Vault application on your system.

Requirements

You need the following installed on your computer:
Node.js version 18 or later
MongoDB (either local installation or MongoDB Atlas)
A code editor such as VS Code

Step 1: Install Dependencies

Open a terminal in the main project folder, where the package.json file is located, and run:

npm install

This will install all required backend packages such as Express, Mongoose, JWT, bcrypt, Nodemailer, and others.

Step 2: Configure Environment Variables

In the backend folder, create a file named `.env` at `backend/.env`.

Inside the `.env` file, add the following values:

PORT=5000
MONGO_URI=your_mongodb_connection_string
JWT_SECRET=your_secret_key

EMAIL_USER=your_email@gmail.com
EMAIL_PASS=your_email_app_password

If you are using MongoDB Atlas, paste your Atlas connection string as the value of `MONGO_URI`.

If you are using local MongoDB, you can use:
MONGO_URI=mongodb://127.0.0.1:27017/healthvault

Step 3: RSA Keys

The project uses RSA encryption for securing data.

Make sure the folder backend/keys exists.
If RSA key files are not present, start the server once and it will automatically generate the keys.

Do not delete these key files after data has been stored. If you delete them, previously encrypted data cannot be decrypted.

Step 4: Start the Backend Server

From the main project folder, run:

npm start

For development mode with automatic restart on file changes, run:

npm run dev

If everything is working correctly, you should see messages in the terminal showing that MongoDB is connected and the server is running on the configured port.

Step 5: Open the Frontend

The frontend is made using static HTML, CSS, and JavaScript files.

Open these files directly in your web browser from the frontend folder:
index.html for the home page
login.html for user login
register.html for new user registration
doctor.html for doctor dashboard
patient.html for patient dashboard
nurse.html for nurse dashboard
trainer.html for trainer dashboard

How the Application Works

When a user registers, their password is securely hashed before being stored.
During login, a JWT token is created for authentication.
Sensitive data such as medical records and workout plans are encrypted using AES, and the AES key is protected using RSA encryption.
When data is retrieved, it is decrypted and its digital signature is verified to ensure integrity and authenticity.

Common Problems and Fixes

If you see an error saying a module cannot be found, run npm install again.

If MongoDB connection fails, check that your MONGO_URI in the .env file is correct and MongoDB is running.

If you see an RSA OAEP decoding error, it usually means data was encrypted with different RSA keys. Delete the old encrypted records and add them again using the current keys.

If the port is already in use, change the PORT value in the .env file to another number such as 5001.

Stopping the Server

To stop the server, go to the terminal where it is running and press Ctrl and C together.

The application should now be running correctly on your system.