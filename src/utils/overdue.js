// backend/utils/overdue.js
// Read-only helper. Computes whether a user currently has any overdue,
// un-returned BORROW request (approval_date + 14 days < now).
// Does not change or gate any existing endpoint by itself.
const { pool } = require('../config/database');

const LOAN_PERIOD_DAYS = 14;

/**
 * Returns { overdueCount, oldestDueDate, bookIds: [], rows: [] } for a user.
 * Always resolves; on DB error returns overdueCount 0 so a transient
 * failure never blocks the user.
 *
 * A borrow is considered overdue when:
 *   - request_type = 'BORROW'
 *   - status       = 'APPROVED'
 *   - due_date < now  (or, if due_date is NULL, approval_date + 14d < now)
 *   - no RETURN request exists in (PENDING, APPROVED, RETURNED) for it
 */
async function getUserOverdueInfo(userId) {
  try {
    const [rows] = await pool.execute(
      `SELECT br.id            AS requestId,
              br.book_id       AS bookId,
              b.title          AS bookTitle,
              br.due_date      AS dueDate,
              br.approval_date AS approvalDate
         FROM book_requests br
         JOIN books b ON b.id = br.book_id
        WHERE br.user_id = ?
          AND br.request_type = 'BORROW'
          AND br.status = 'APPROVED'
          AND (
                (br.due_date IS NOT NULL AND br.due_date < UTC_TIMESTAMP())
             OR (br.due_date IS NULL
                 AND br.approval_date IS NOT NULL
                 AND DATE_ADD(br.approval_date, INTERVAL ? DAY) < UTC_TIMESTAMP())
          )
          AND NOT EXISTS (
                SELECT 1 FROM book_requests r
                 WHERE r.user_id = br.user_id
                   AND r.book_id = br.book_id
                   AND r.request_type = 'RETURN'
                   AND r.status IN ('PENDING', 'APPROVED', 'RETURNED')
          )
        ORDER BY br.due_date ASC`,
      [userId, LOAN_PERIOD_DAYS]
    );

    const overdueCount = rows.length;
    const oldestDueDate = overdueCount > 0 ? rows[0].dueDate : null;
    const bookIds = rows.map(r => r.bookId);

    return { overdueCount, oldestDueDate, bookIds, rows };
  } catch (e) {
    console.error('getUserOverdueInfo failed:', e);
    return { overdueCount: 0, oldestDueDate: null, bookIds: [], rows: [] };
  }
}

module.exports = { getUserOverdueInfo, LOAN_PERIOD_DAYS };
