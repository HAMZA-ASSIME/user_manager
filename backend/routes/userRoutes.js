const express = require('express');
const router = express.Router();
const userController = require('../controllers/userController');
const verifyToken = require('../middleware/authMiddleware');

// Public routes
router.post('/register', userController.register);
router.post('/login', userController.login);

// Protected routes
router.get('/users', verifyToken, userController.getUsers);
router.delete('/users/:id', verifyToken, userController.deleteUser);

module.exports = router;
