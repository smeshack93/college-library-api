const express = require('express');
const router = express.Router();
const { authMiddleware } = require('../middleware/auth');
const User = require('../models/User');
const { pool } = require('../config/database');

// ============================================================
// EXISTING — Android FCM token (unchanged, writes to fcm_token)
// ============================================================
router.post('/fcm-token', authMiddleware, async (req, res) => {
  try {
    const { token } = req.body;
    if (!token) return res.status(400).json({ success: false, message: 'Token required' });
    await User.updateFcmToken(req.user.id, token);
    res.json({ success: true });
  } catch (e) {
    console.error('User FCM token update error:', e);
    res.status(500).json({ success: false, message: 'Failed to update FCM token' });
  }
});

// ============================================================
// NEW — Web FCM token (writes to fcm_token_web).
// Android does not call this. Body shape is identical to the
// Android endpoint so future clients can share the same DTO.
// ============================================================
router.post('/fcm-token-web', authMiddleware, async (req, res) => {
  try {
    const { token } = req.body;
    if (!token) return res.status(400).json({ success: false, message: 'Token required' });
    await pool.execute(
      'UPDATE users SET fcm_token_web = ? WHERE id = ?',
      [String(token), req.user.id]
    );
    res.json({ success: true });
  } catch (e) {
    console.error('User Web FCM token update error:', e);
    res.status(500).json({ success: false, message: 'Failed to update web FCM token' });
  }
});

// ============================================================
// EXISTING — Institution branding (unchanged)
// ============================================================
router.get('/institution-branding', authMiddleware, async (req, res) => {
  try {
    const institution = req.user.institution || null;
    if (!institution) {
      return res.json({ success: true, data: null });
    }
    const [rows] = await pool.execute(
      `SELECT institution_name, logo_image_url, banner_image_url 
         FROM institution_branding WHERE institution_name = ? LIMIT 1`,
      [institution]
    );
    res.json({ success: true, data: rows[0] || null });
  } catch (e) {
    console.error('Institution branding fetch error:', e);
    res.status(500).json({ success: false, message: 'Failed to load branding' });
  }
});

// ============================================================
// NEW — Student institution transfer request.
// This is the path Android's ApiService calls:
//   POST /api/user/institution-request
// Previously this route existed only on the auth router
// (/api/auth/institution-request), which Android never calls.
// Keeping both endpoints keeps backward compatibility for any
// web caller that used /api/auth/institution-request.
// ============================================================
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

    // Guard against duplicate pending requests from the same student
    // to the same target institution — prevents spamming the admin.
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
      `INSERT INTO institution_requests
         (user_id, user_type, current_institution, requested_institution, reason)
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

module.exports = router;
