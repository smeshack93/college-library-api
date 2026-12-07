// backend/routes/overdue.js
const express = require('express');
const router = express.Router();
const { authMiddleware } = require('../middleware/auth');
const { getUserOverdueInfo } = require('../utils/overdue');

/**
 * GET /api/overdue/me
 * Returns the current user's overdue information.
 * Read-only. Does not block anything on the server.
 */
router.get('/me', authMiddleware, async (req, res) => {
  try {
    const info = await getUserOverdueInfo(req.user.id);
    res.json({
      success: true,
      overdueCount: info.overdueCount,
      oldestDueDate: info.oldestDueDate,
      items: info.rows.map(r => ({
        requestId: r.requestId,
        bookId:    r.bookId,
        bookTitle: r.bookTitle,
        dueDate:   r.dueDate
      }))
    });
  } catch (e) {
    console.error('overdue/me failed:', e);
    res.status(500).json({ success: false, message: 'Failed to load overdue info' });
  }
});

module.exports = router;
