package registry

import (
	"context"
	"math"
	"strconv"
)

// Limit bytes, not Unicode characters, at the SQLite projection boundary.
const ActivityDetailPreviewBytes = 512
const ActivityDetailChunkBytes = 16 * 1024
const activityDetailBlobSQL = "CAST(COALESCE(detail, '') AS BLOB)"
const activityDetailSizeSQL = "length(" + activityDetailBlobSQL + ")"

var activityDetailPreviewSQL = "substr(" + activityDetailBlobSQL + ",1," + strconv.Itoa(ActivityDetailPreviewBytes) + ")"

type ActivityDetailChunk struct {
	ID                       int64
	Actor, Action, Timestamp string
	Offset, TotalBytes       int64
	Data                     []byte
}

// An immutable audit row is read in bounded byte ranges. Do not use a text
// substring: invalid UTF-8 and embedded NUL are legitimate legacy evidence.
func (s *Store) ActivityDetail(ctx context.Context, id, offset int64) (ActivityDetailChunk, error) {
	if id <= 0 || offset < 0 || offset%ActivityDetailChunkBytes != 0 || offset > math.MaxInt64-ActivityDetailChunkBytes {
		return ActivityDetailChunk{}, &LookupError{Code: "INVALID_ARGUMENTS", Message: "invalid activity id or detail byte offset"}
	}
	item := ActivityDetailChunk{ID: id, Offset: offset}
	q := "SELECT actor,action,timestamp," + activityDetailSizeSQL + ",substr(" + activityDetailBlobSQL + ",?,?) FROM activity WHERE id=?"
	if err := s.db.QueryRowContext(ctx, q, offset+1, ActivityDetailChunkBytes, id).Scan(&item.Actor, &item.Action, &item.Timestamp, &item.TotalBytes, &item.Data); err != nil {
		return ActivityDetailChunk{}, err
	}
	if (offset > 0 && offset >= item.TotalBytes) || int64(len(item.Data)) != min(int64(ActivityDetailChunkBytes), item.TotalBytes-offset) {
		return ActivityDetailChunk{}, &LookupError{Code: "INVALID_ARGUMENTS", Message: "invalid activity detail range"}
	}
	return item, nil
}
