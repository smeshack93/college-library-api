const express = require('express');
const router = express.Router();
const rateLimit = require('express-rate-limit');
const { body, validationResult } = require('express-validator');
const AuthController = require('../controllers/authController');
const { authMiddleware, optionalAuthMiddleware } = require('../middleware/auth');
const PasswordPolicy = require('../utils/passwordPolicy');
const { pool } = require('../config/database');

const validateRequest = (req, res, next) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({
      success: false,
      message: errors.array()[0].msg,
      errors: errors.array()
    });
  }
  next();
};

const passwordStrengthValidator = body('password').custom((value) => {
  if (!PasswordPolicy.isValid(value)) {
    throw new Error(PasswordPolicy.requirementShort());
  }
  return true;
});

const newPasswordStrengthValidator = body('newPassword').custom((value) => {
  if (!PasswordPolicy.isValid(value)) {
    throw new Error(PasswordPolicy.requirementShort());
  }
  return true;
});

// ---- Rate limiters (UNCHANGED) ----
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Too many login attempts. Please try again in a few minutes.'
  }
});

const registerLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Too many registration attempts. Please try again later.'
  }
});

const forgotPasswordLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Too many password reset requests. Please try again later.'
  }
});

const resetPasswordLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Too many password reset attempts. Please try again later.'
  }
});

// --- Authentication Routes (unchanged) ---

router.post('/login', loginLimiter, [
  body().custom((value, { req }) => {
    const identifier = req.body.identifier || req.body.email || req.body.username;
    if (!identifier || typeof identifier !== 'string' || !identifier.trim()) {
      throw new Error('Email, username, or employee ID is required');
    }
    return true;
  }),
  body('password').notEmpty().withMessage('Password is required'),
  validateRequest
], AuthController.login);

router.post('/register', registerLimiter, [
  body('username').notEmpty().withMessage('Username is required').trim(),
  body('email').isEmail().withMessage('Valid email is required').normalizeEmail(),
  body('fullName').notEmpty().withMessage('Full name is required').trim(),
  passwordStrengthValidator,
  body('level').optional().trim(),
  body('ntaLevel').optional().trim(),
  body('phone').optional().trim(),
  body('institution').optional().trim(),
  body('college').optional().trim(),
  validateRequest
], AuthController.register);

router.post('/forgot-password', forgotPasswordLimiter, [
  body('email').isEmail().withMessage('Valid email is required').normalizeEmail(),
  body('role').optional().trim(),
  validateRequest
], AuthController.forgotPassword);

router.post('/reset-password', resetPasswordLimiter, [
  body().custom((value, { req }) => {
    const token = req.body.token;
    const employeeId = req.body.employeeId;
    if ((!token || String(token).trim() === '') &&
        (!employeeId || String(employeeId).trim() === '')) {
      throw new Error('Reset token or employeeId is required');
    }
    return true;
  }),
  newPasswordStrengthValidator,
  validateRequest
], AuthController.resetPassword);

const changePasswordValidation = [
  optionalAuthMiddleware,
  body('userId').optional().isInt({ min: 1 }).withMessage('Valid userId is required'),
  body('currentPassword').notEmpty().withMessage('Current password is required'),
  newPasswordStrengthValidator,
  validateRequest
];

router.post('/change-password', changePasswordValidation, AuthController.changePassword);
router.put('/change-password', changePasswordValidation, AuthController.changePassword);

router.put('/profile', authMiddleware, AuthController.updateProfile);

/**
 * @route   POST /api/auth/institution-request
 * @desc    Submit student/user institution transfer request.
 *
 * NOTE: This route is kept for backward compatibility. Android's
 * ApiService calls POST /api/user/institution-request (handled in
 * user.js). The canonical new endpoint is the user router. Both
 * write to the same table with identical semantics.
 *
 * @access  Private (User only)
 */
router.post('/institution-request', authMiddleware, async (req, res) => {
  try {
    const userId = req.user.id;
    const { requestedInstitution, reason } = req.body || {};

    if (!requestedInstitution || String(requestedInstitution).trim() === '') {
      return res.status(400).json({
        success: false,
        message: 'Requested institution is required'
      });
    }

    const currentInst = req.user.institution || 'Unassigned';

    const [dupes] = await pool.execute(
      `SELECT id FROM institution_requests
        WHERE user_id = ?
          AND user_type = 'STUDENT'
          AND status = 'PENDING'
          AND requested_institution = ?
        LIMIT 1`,
      [userId, String(requestedInstitution).trim()]
    );
    if (dupes.length > 0) {
      return res.status(409).json({
        success: false,
        message: 'You already have a pending request for this institution.'
      });
    }

    await pool.execute(
      `INSERT INTO institution_requests (user_id, user_type, current_institution, requested_institution, reason)
       VALUES (?, 'STUDENT', ?, ?, ?)`,
      [userId, currentInst, String(requestedInstitution).trim(), reason || '']
    );

    return res.json({
      success: true,
      message: 'Institution transfer request submitted to Administrator.'
    });
  } catch (e) {
    console.error('Student institution request error:', e);
    return res.status(500).json({
      success: false,
      message: 'Failed to submit institution request'
    });
  }
});

// ============================================================
// Cookie-aware logout. Uses optionalAuthMiddleware so that
// a request without a valid token still returns success — the
// point of logout is to end the session, not to be authenticated.
// The controller handles both Bearer and cookie paths.
// ============================================================
router.post('/logout', optionalAuthMiddleware, AuthController.logout);

// ============================================================
// Web-support endpoints. authMiddleware guards both, so
// both Android and web callers can use them. No rate limiter
// (already authenticated; refresh is not a brute-force surface).
//
// Android does not call these today. Nothing about its behavior
// changes because the endpoints do not exist in Android's API
// surface (com.library.data.api.ApiService).
// ============================================================
router.post('/refresh', authMiddleware, AuthController.refresh);

router.get('/me', authMiddleware, AuthController.me);


module.exports = router;
