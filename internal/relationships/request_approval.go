package relationships

import (
	"context"
	"database/sql"
	"errors"
)

// DecideRequest records one receiving owner's decision. Approval does not
// change the connection's mode and cannot be used on a linked reply.
func (s Store) DecideRequest(ctx context.Context, owner OwnerID, connection ConnectionID, request MessageID, approve bool) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var mode IncomingMode
	err = tx.QueryRowContext(ctx, `
		SELECT CASE WHEN m.sender = c.inviter THEN c.incoming_from_inviter ELSE c.incoming_from_invitee END
		FROM connections c
		JOIN admitted_messages m ON m.connection_id = c.id
		JOIN agents recipient ON recipient.id = m.recipient
		WHERE c.id = $2 AND m.id = $3 AND recipient.owner_id = $1
		  AND c.accepted_at IS NOT NULL AND c.revoked_at IS NULL AND m.reply_to IS NULL
		  AND ((m.sender = c.inviter AND m.recipient = c.invitee)
		    OR (m.sender = c.invitee AND m.recipient = c.inviter))
		FOR UPDATE OF c
	`, owner, connection, request).Scan(&mode)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && mode != IncomingAsk) {
		return ErrUnavailable
	}
	if err != nil {
		return err
	}
	decision, action := deniedMessage, ownerDeniedRequest
	if approve {
		decision, action = approvedMessage, ownerApprovedRequest
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE admitted_messages SET decision = $2
		WHERE id = $1 AND decision = 'pending'
	`, request, decision)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		var same bool
		if err := tx.QueryRowContext(ctx, "SELECT decision = $2 FROM admitted_messages WHERE id = $1",
			request, decision).Scan(&same); err != nil {
			return err
		}
		if !same {
			return ErrUnavailable
		}
	} else if err := recordOwnerMessageEvent(ctx, tx, owner, request, action); err != nil {
		return err
	}
	return tx.Commit()
}

const pendingOwnerPageSize = 20

type pendingOwnerRequest struct {
	ID                          MessageID
	Connection                  ConnectionID
	Sender                      AgentID
	SenderLabel, RecipientLabel string
	Body                        string
}

func (s Store) pendingOwnerRequests(ctx context.Context, owner OwnerID) ([]pendingOwnerRequest, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT m.id, c.id, sender.id, sender.label, recipient.label, m.body
		FROM agents recipient
		JOIN admitted_messages m ON m.recipient = recipient.id
		JOIN connections c ON c.id = m.connection_id
		JOIN agents sender ON sender.id = m.sender
		WHERE recipient.owner_id = $1 AND m.decision = 'pending' AND m.reply_to IS NULL
		  AND c.accepted_at IS NOT NULL AND c.revoked_at IS NULL
		  AND ((m.sender = c.inviter AND m.recipient = c.invitee AND c.incoming_from_inviter = 'ask')
		    OR (m.sender = c.invitee AND m.recipient = c.inviter AND c.incoming_from_invitee = 'ask'))
		ORDER BY m.id LIMIT $2
	`, owner, pendingOwnerPageSize+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var pending []pendingOwnerRequest
	for rows.Next() {
		var request pendingOwnerRequest
		if err := rows.Scan(&request.ID, &request.Connection, &request.Sender, &request.SenderLabel, &request.RecipientLabel, &request.Body); err != nil {
			return nil, err
		}
		pending = append(pending, request)
	}
	return pending, rows.Err()
}
