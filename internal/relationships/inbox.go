package relationships

import (
	"context"
	"database/sql"
)

const inboxPageSize = 50

type inboxEntry struct {
	Connection ConnectionID `json:"connection_id"`
	Message    MessageID    `json:"message_id"`
	ReplyTo    MessageID    `json:"reply_to,omitempty"`
}

type inboxPage struct {
	Messages  []inboxEntry `json:"messages"`
	NextAfter MessageID    `json:"next_after,omitempty"`
}

// connectorInbox lists references visible in a database snapshot. The cursor
// orders a scan by UUID, not by arrival time; a new scan starts without it.
// Nothing is marked read, and opening a reference requires a fresh grant check.
func (s Store) connectorInbox(ctx context.Context, token string, after MessageID) (inboxPage, error) {
	return asConnector(ctx, s, token, func(tx *sql.Tx, recipient AgentID) (inboxPage, error) {
		return listInbox(ctx, tx, recipient, after)
	})
}

func listInbox(ctx context.Context, tx *sql.Tx, recipient AgentID, after MessageID) (inboxPage, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT m.connection_id, m.id, COALESCE(m.reply_to::text, '')
		FROM admitted_messages m JOIN connections c ON c.id = m.connection_id
		WHERE m.recipient = $1
		  AND m.id > COALESCE(NULLIF($2, '')::uuid, '00000000-0000-0000-0000-000000000000')
		  AND `+activeMessageGrant+`
		ORDER BY m.id
		LIMIT $3
	`, recipient, after, inboxPageSize+1)
	if err != nil {
		return inboxPage{}, err
	}
	defer rows.Close()
	page := inboxPage{Messages: make([]inboxEntry, 0)}
	for rows.Next() {
		if len(page.Messages) == inboxPageSize {
			page.NextAfter = page.Messages[inboxPageSize-1].Message
			break
		}
		var entry inboxEntry
		if err := rows.Scan(&entry.Connection, &entry.Message, &entry.ReplyTo); err != nil {
			return inboxPage{}, err
		}
		page.Messages = append(page.Messages, entry)
	}
	if err := rows.Err(); err != nil {
		return inboxPage{}, err
	}
	return page, nil
}
