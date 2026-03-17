const express = require('express');
const { registerUser, loginUser, getUserProfile, refreshAccessToken, logoutUser, verifyEmail, forgotPassword, resetPassword } = require('../controllers/user.controller');
const { protect } = require('../middlewares/auth.middleware');

const router = express.Router();

router.post('/register', registerUser);
router.post('/login', loginUser);
router.post('/logout', logoutUser);
router.post('/refresh', refreshAccessToken);
router.post('/forgot-password', forgotPassword);
router.post('/reset-password', resetPassword);
router.get('/verify-email', verifyEmail);
router.get('/profile', protect, getUserProfile);

module.exports = router;
