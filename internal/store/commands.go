// File purpose: Records event targets, delivery attempts and authenticated receipts.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package store

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/RealisLux/NeoDSE/internal/instruction"
	"github.com/RealisLux/NeoDSE/internal/protocol"
)

// PendingCommand holds a transient payload in memory until the only send attempt.
type PendingCommand struct {
	TenantID  string
	EventID   string
	AgentID   string
	Command   instruction.Command
	ExpiresAt time.Time
}

// EventState is the durable API projection for a dispatched operation.
type EventState struct {
	EventID    string     `json:"event_id"`
	Targets    []string   `json:"targets"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
	Receipts   []Receipt  `json:"receipts"`
	Deliveries []Delivery `json:"deliveries"`
}

// Receipt is the durable public outcome of one authenticated agent operation.
type Receipt struct {
	AgentID   string    `json:"agent_id"`
	Status    string    `json:"status"`
	Operation string    `json:"operation,omitempty"`
	Error     string    `json:"error,omitempty"`
	Details   string    `json:"details,omitempty"`
	Value     string    `json:"value,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

// CreateStateEvent atomically records a reconciliation target and returns the
// exact complete snapshot it describes, before any network delivery.
func (store *Store) CreateStateEvent(ctx context.Context, tenant, eventID, source, agentID string, now time.Time) (DesiredRecord, error) {
	if eventID == "" || len(eventID) > 128 || source == "" || len(source) > 128 || agentID == "" || len(agentID) > 128 {
		return DesiredRecord{}, errorsInvalid("desired-state event metadata is incomplete")
	}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return DesiredRecord{}, err
	}
	defer tx.Rollback()
	record, err := loadDesired(ctx, tx, tenant, agentID)
	if err != nil {
		return DesiredRecord{}, err
	}
	if err := insertEvent(ctx, tx, tenant, eventID, source, storeTimestamp(now)); err != nil {
		return DesiredRecord{}, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO event_targets(tenant_id,event_id,agent_id,operation,desired_generation,desired_revision) VALUES(?,?,?,'desired_state',?,?)`,
		tenant, eventID, agentID, record.Generation, record.Revision); err != nil {
		return DesiredRecord{}, err
	}
	if err := tx.Commit(); err != nil {
		return DesiredRecord{}, err
	}
	return record, nil
}

// CreateCommand records one transient command for every target before delivery.
func (store *Store) CreateCommand(ctx context.Context, tenant, eventID, source string, targets []string, command instruction.Command, now, expiresAt time.Time) ([]PendingCommand, error) {
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	records, err := queueCommands(ctx, tx, tenant, eventID, source, targets, command, now, expiresAt, nil)
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return records, nil
}

// queueCommands records only metadata. A broadcast rejects offline targets at admission.
func queueCommands(ctx context.Context, tx *sql.Tx, tenant, eventID, source string, targets []string, command instruction.Command, now, expiresAt time.Time, online func(string) bool) ([]PendingCommand, error) {
	if len(targets) == 0 || eventID == "" || !expiresAt.After(now) {
		return nil, errorsInvalid("command metadata is incomplete")
	}
	if err := command.Validate(); err != nil {
		return nil, errorsInvalid(err.Error())
	}
	stamp := storeTimestamp(now)
	expiry := storeTimestamp(expiresAt)
	if err := insertEvent(ctx, tx, tenant, eventID, source, stamp); err != nil {
		return nil, err
	}
	records := make([]PendingCommand, 0, len(targets))
	for _, agentID := range targets {
		status, reason := "queued", ""
		if online != nil && !online(agentID) {
			status, reason = "rejected", "agent offline"
		} else {
			records = append(records, PendingCommand{TenantID: tenant, EventID: eventID, AgentID: agentID, Command: command, ExpiresAt: expiresAt.UTC()})
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO event_targets(tenant_id,event_id,agent_id,operation,expires_at,delivery_status,delivery_reason) VALUES(?,?,?,?,?,?,?)`,
			tenant, eventID, agentID, command.Type(), expiry, status, reason); err != nil {
			return nil, err
		}
	}
	return records, nil
}

func insertEvent(ctx context.Context, tx *sql.Tx, tenant, eventID, source, stamp string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO command_events(tenant_id,event_id,source,created_at,updated_at) VALUES(?,?,?,?,?)`, tenant, eventID, source, stamp, stamp)
	return err
}

// SaveReceipt advances only the issued operation. Duplicates and late reports
// have no effects, including no new history or restart reconciliation.
func (store *Store) SaveReceipt(ctx context.Context, tenant, eventID string, receipt Receipt) (bool, error) {
	if err := validateReceipt(eventID, receipt); err != nil {
		return false, err
	}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	reason := receipt.Error
	if receipt.Status == "accepted" && receipt.hiddenOverlay() {
		reason = receipt.Details
	}
	result, err := tx.StmtContext(ctx, store.statements.receiptOutcome).ExecContext(ctx,
		receipt.Status, reason, tenant, eventID, receipt.AgentID, receipt.Operation, receipt.Status)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	if count == 0 {
		var operation, status string
		if err := tx.QueryRowContext(ctx, `SELECT operation,delivery_status FROM event_targets WHERE tenant_id=? AND event_id=? AND agent_id=?`,
			tenant, eventID, receipt.AgentID).Scan(&operation, &status); err != nil {
			return false, mapSQLError(err)
		}
		if operation != receipt.Operation || status == "queued" {
			return false, ErrInvalidState
		}
		return false, nil
	}
	if _, err := tx.StmtContext(ctx, store.statements.receiptInsert).ExecContext(ctx,
		eventID, receipt.AgentID, receipt.Status, receipt.Error, receipt.Details, receipt.Value, storeTimestamp(receipt.Timestamp)); err != nil {
		return false, err
	}
	stamp := storeTimestamp(time.Now())
	if receipt.Operation == "desired_state" && receipt.Status == "accepted" {
		if err := resolveEarlierDesiredTargets(ctx, tx, eventID, receipt, stamp); err != nil {
			return false, err
		}
	}
	if _, err = tx.StmtContext(ctx, store.statements.eventUpdated).ExecContext(ctx, stamp, eventID); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// resolveEarlierDesiredTargets settles unresolved deliveries of the same or an
// older complete state once an agent applies a revision. A display that was
// offline receives changes through a reconciliation event, so the event returned
// to the operator would otherwise stay queued. Matching revisions were applied;
// older ones were superseded before the display could apply them.
func resolveEarlierDesiredTargets(ctx context.Context, tx *sql.Tx, eventID string, receipt Receipt, stamp string) error {
	var generation sql.NullString
	var revision sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT desired_generation,desired_revision FROM event_targets WHERE event_id=? AND agent_id=?`, eventID, receipt.AgentID).Scan(&generation, &revision); err != nil {
		return err
	}
	if !generation.Valid || !revision.Valid {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE command_events SET updated_at=max(updated_at,?) WHERE event_id IN (SELECT event_id FROM event_targets WHERE agent_id=? AND event_id<>? AND desired_generation=? AND desired_revision IS NOT NULL AND desired_revision<=? AND delivery_status IN ('queued','uncertain','received'))`,
		stamp, receipt.AgentID, eventID, generation.String, revision.Int64); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE event_targets SET delivery_status=CASE WHEN desired_revision=? THEN 'accepted' ELSE 'expired' END,delivery_reason=substr(CASE WHEN desired_revision=? THEN 'applied through event ' || ? ELSE 'superseded by revision ' || ? END,1,128) WHERE agent_id=? AND event_id<>? AND desired_generation=? AND desired_revision IS NOT NULL AND desired_revision<=? AND delivery_status IN ('queued','uncertain','received')`,
		revision.Int64, revision.Int64, eventID, revision.Int64, receipt.AgentID, eventID, generation.String, revision.Int64)
	return err
}

func (r Receipt) hiddenOverlay() bool {
	return (r.Operation == "banner" || r.Operation == "border") && r.Value == protocol.OverlayHidden
}

// validateReceipt protects the durable boundary from malformed or unbounded agent data.
func validateReceipt(eventID string, receipt Receipt) error {
	if eventID == "" || len(eventID) > 128 || receipt.AgentID == "" || len(receipt.AgentID) > 128 || receipt.Timestamp.IsZero() {
		return errorsInvalid("receipt metadata is incomplete")
	}
	if len(receipt.Error) > protocol.ReceiptErrorMaxBytes || len(receipt.Details) > protocol.ReceiptDetailsMaxBytes || len(receipt.Value) > protocol.ReceiptValueMaxBytes || strings.ContainsRune(receipt.Error, '\x00') || strings.ContainsRune(receipt.Details, '\x00') || strings.ContainsRune(receipt.Value, '\x00') {
		return errorsInvalid("receipt error is outside supported bounds")
	}
	acceptOnly := receipt.Operation == "desired_state" || receipt.Operation == "reboot" || receipt.Operation == "shutdown" || receipt.hiddenOverlay()
	switch receipt.Status {
	case "received", "failed", "unsupported":
	case "accepted", "completed":
		if (receipt.Status == "accepted") != acceptOnly {
			return errorsInvalid("receipt success status does not match operation")
		}
	case "expired":
		if receipt.Operation == "desired_state" {
			return errorsInvalid("desired state has no expiry")
		}
	default:
		return errorsInvalid("receipt status is invalid")
	}
	switch instruction.CommandType(receipt.Operation) {
	case "desired_state", instruction.CommandDisplay, instruction.CommandDisplayVolume, instruction.CommandSound, instruction.CommandSerial, instruction.CommandBanner, instruction.CommandBorder,
		instruction.CommandReload, instruction.CommandRestart, instruction.CommandReboot, instruction.CommandShutdown:
		return nil
	default:
		return errorsInvalid("receipt operation is invalid")
	}
}

// Event returns targets and receipts for one persisted operation.
func (store *Store) Event(ctx context.Context, tenant, eventID string) (EventState, error) {
	return store.EventAt(ctx, tenant, eventID, time.Time{})
}

// EventAt projects expiry without a write transaction on each dashboard poll.
// The send path independently checks the deadline before claiming the target.
func (store *Store) EventAt(ctx context.Context, tenant, eventID string, now time.Time) (EventState, error) {
	var state EventState
	tx, err := store.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return state, mapSQLError(err)
	}
	defer tx.Rollback()
	var created, updated string
	err = tx.QueryRowContext(ctx, `SELECT event_id,created_at,updated_at FROM command_events WHERE tenant_id=? AND event_id=?`, tenant, eventID).Scan(&state.EventID, &created, &updated)
	if err != nil {
		return state, mapSQLError(err)
	}
	if state.CreatedAt, err = time.Parse(time.RFC3339Nano, created); err != nil {
		return state, err
	}
	if state.UpdatedAt, err = time.Parse(time.RFC3339Nano, updated); err != nil {
		return state, err
	}
	state.Receipts, err = eventReceipts(ctx, tx, eventID)
	if err != nil {
		return state, err
	}
	state.Deliveries, err = readDeliveries(tx.QueryContext(ctx, selectDeliveries, storeTimestamp(now), tenant, eventID))
	if err != nil {
		return state, err
	}
	for _, delivery := range state.Deliveries {
		state.Targets = append(state.Targets, delivery.AgentID)
	}
	return state, tx.Commit()
}

// eventReceipts loads authenticated receipt history in insertion order.
func eventReceipts(ctx context.Context, tx *sql.Tx, eventID string) ([]Receipt, error) {
	rows, err := tx.QueryContext(ctx, `SELECT agent_id,status,operation,error,details,value,reported_at FROM command_receipts JOIN event_targets USING(event_id,agent_id) WHERE event_id=? ORDER BY id`, eventID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var receipts []Receipt
	for rows.Next() {
		var receipt Receipt
		var reportedAt string
		if err := rows.Scan(&receipt.AgentID, &receipt.Status, &receipt.Operation, &receipt.Error, &receipt.Details, &receipt.Value, &reportedAt); err != nil {
			return nil, err
		}
		receipt.Timestamp, err = time.Parse(time.RFC3339Nano, reportedAt)
		if err != nil {
			return nil, err
		}
		receipts = append(receipts, receipt)
	}
	return receipts, rows.Err()
}
