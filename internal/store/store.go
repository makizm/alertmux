// Package store is all persistence. Raw message bodies live in DATA_DIR/spool/<id>.eml; everything else is in
// SQLite (DATA_DIR/relay.db). The schema is the one the Node.js release created, so existing data carries over.
package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	_ "modernc.org/sqlite"

	"github.com/makizm/alertmux/internal/bus"
	"github.com/makizm/alertmux/internal/secrets"
	"github.com/makizm/alertmux/internal/settings"
)

type DestinationRecord struct {
	ID      string         `json:"id"`
	Name    string         `json:"name"`
	Kind    string         `json:"kind"`
	Enabled bool           `json:"enabled"`
	Config  map[string]any `json:"config"`
	// Secrets holds decrypted values. Never sent to the browser.
	Secrets   map[string]string `json:"-"`
	CreatedAt int64             `json:"createdAt"`
	UpdatedAt int64             `json:"updatedAt"`
}

type RouteMatch struct {
	Senders          []string `json:"senders"`
	SenderDomains    []string `json:"senderDomains"`
	RecipientDomains []string `json:"recipientDomains"`
}

type RouteRule struct {
	ID             int64      `json:"id"`
	Name           string     `json:"name"`
	Enabled        bool       `json:"enabled"`
	Match          RouteMatch `json:"match"`
	DestinationIDs []string   `json:"destinationIds"`
	Stop           bool       `json:"stop"`
}

// Delivery statuses; a message additionally can be "partial" or "rejected".
const (
	StatusQueued   = "queued"
	StatusSending  = "sending"
	StatusRetrying = "retrying"
	StatusSent     = "sent"
	StatusFailed   = "failed"
	StatusPartial  = "partial"
	StatusRejected = "rejected"
)

type MessageRow struct {
	ID        string  `json:"id"`
	CreatedAt int64   `json:"createdAt"`
	UpdatedAt int64   `json:"updatedAt"`
	ClientIP  string  `json:"clientIp"`
	Helo      string  `json:"helo"`
	AuthUser  *string `json:"authUser"`
	MailFrom  string  `json:"mailFrom"`
	// SendAs is the mailbox the message is delivered as (MAIL FROM, or the fixed sender).
	SendAs       string   `json:"sendAs"`
	RcptTo       []string `json:"rcptTo"`
	HeaderFrom   string   `json:"headerFrom"`
	Subject      string   `json:"subject"`
	MessageID    string   `json:"messageId"`
	Size         int64    `json:"size"`
	Status       string   `json:"status"`
	Attempts     int      `json:"attempts"`
	LastError    *string  `json:"lastError"`
	Destinations []string `json:"destinations"`
}

type DeliveryRow struct {
	MessageID     string  `json:"messageId"`
	DestinationID string  `json:"destinationId"`
	Status        string  `json:"status"`
	Attempts      int     `json:"attempts"`
	NextAttemptAt int64   `json:"nextAttemptAt"`
	LastError     *string `json:"lastError"`
	UpstreamID    *string `json:"upstreamId"`
}

type AttemptRow struct {
	ID            int64  `json:"id"`
	MessageID     string `json:"messageId"`
	DestinationID string `json:"destinationId"`
	At            int64  `json:"at"`
	OK            bool   `json:"ok"`
	Code          string `json:"code"`
	Detail        string `json:"detail"`
	DurationMs    int64  `json:"durationMs"`
}

type EventRow struct {
	ID      int64  `json:"id"`
	At      int64  `json:"at"`
	Level   string `json:"level"`
	Type    string `json:"type"`
	Message string `json:"message"`
	Data    any    `json:"data"`
}

type RelayUser struct {
	ID         int64  `json:"id"`
	Username   string `json:"username"`
	Note       string `json:"note"`
	CreatedAt  int64  `json:"createdAt"`
	LastUsedAt *int64 `json:"lastUsedAt"`
}

const schema = `
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS destinations (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
  config TEXT NOT NULL, secrets TEXT NOT NULL DEFAULT '{}', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS routes (
  id INTEGER PRIMARY KEY AUTOINCREMENT, position INTEGER NOT NULL, name TEXT NOT NULL, enabled INTEGER NOT NULL,
  match TEXT NOT NULL, destination_ids TEXT NOT NULL, stop INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS relay_users (
  id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE COLLATE NOCASE, password_hash TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, last_used_at INTEGER);
CREATE TABLE IF NOT EXISTS messages (
  id TEXT PRIMARY KEY, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, client_ip TEXT NOT NULL,
  helo TEXT NOT NULL, auth_user TEXT, mail_from TEXT NOT NULL, send_as TEXT NOT NULL DEFAULT '', rcpt_to TEXT NOT NULL, header_from TEXT NOT NULL,
  subject TEXT NOT NULL, message_id TEXT NOT NULL, size INTEGER NOT NULL, status TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0, last_error TEXT, destinations TEXT NOT NULL DEFAULT '[]');
CREATE INDEX IF NOT EXISTS messages_created ON messages(created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS messages_status ON messages(status);
CREATE TABLE IF NOT EXISTS deliveries (
  message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE, destination_id TEXT NOT NULL,
  status TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at INTEGER NOT NULL,
  last_error TEXT, upstream_id TEXT, PRIMARY KEY (message_id, destination_id));
CREATE INDEX IF NOT EXISTS deliveries_due ON deliveries(status, next_attempt_at);
CREATE TABLE IF NOT EXISTS attempts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
  destination_id TEXT NOT NULL, at INTEGER NOT NULL, ok INTEGER NOT NULL, code TEXT NOT NULL, detail TEXT NOT NULL,
  duration_ms INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS attempts_message ON attempts(message_id);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, level TEXT NOT NULL, type TEXT NOT NULL,
  message TEXT NOT NULL, data TEXT);
CREATE INDEX IF NOT EXISTS events_at ON events(at);
`

func nowMs() int64 { return time.Now().UnixMilli() }

// NewMessageID is time-ordered: base-36 milliseconds padded to 9 characters, then 10 random hex digits.
func NewMessageID() string {
	ts := strconv.FormatInt(nowMs(), 36)
	if len(ts) < 9 {
		ts = strings.Repeat("0", 9-len(ts)) + ts
	}
	b := make([]byte, 5)
	_, _ = rand.Read(b)
	return ts + hex.EncodeToString(b)
}

type Store struct {
	DB          *sql.DB
	dataDir     string
	spoolDir    string
	box         *secrets.Box
	defaultPort int
	bus         *bus.Bus
	// statusMu serializes RefreshMessageStatus. Its read of the deliveries and its write of the message are
	// separate statements, so without it two deliveries finishing together could leave a stale status behind.
	statusMu sync.Mutex
}

func Open(dataDir string, box *secrets.Box, defaultSMTPPort int, b *bus.Bus) (*Store, error) {
	spool := filepath.Join(dataDir, "spool")
	if err := os.MkdirAll(spool, 0o700); err != nil {
		return nil, err
	}
	dsn := "file:" + filepath.Join(dataDir, "relay.db") +
		"?_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// One connection: SQLite serializes writes anyway, and this keeps transactions simple.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("database schema: %w", err)
	}
	return &Store{DB: db, dataDir: dataDir, spoolDir: spool, box: box, defaultPort: defaultSMTPPort, bus: b}, nil
}

func (s *Store) Close() error { return s.DB.Close() }

// DataDir is DATA_DIR, for packages that keep files of their own next to the database.
func (s *Store) DataDir() string { return s.dataDir }

// Box encrypts with SECRET_KEY, for secrets kept outside the database (see SetKV).
func (s *Store) Box() *secrets.Box { return s.box }

func (s *Store) publish(typ string, data any) {
	if s.bus != nil {
		s.bus.Publish(typ, data)
	}
}

func jsonList(v string) []string {
	out := []string{}
	_ = json.Unmarshal([]byte(v), &out)
	if out == nil {
		out = []string{}
	}
	return out
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ---- settings ----

func (s *Store) GetSettings() settings.Settings {
	var raw string
	patch := map[string]any{}
	if err := s.DB.QueryRow(`SELECT value FROM kv WHERE key = 'settings'`).Scan(&raw); err == nil {
		_ = json.Unmarshal([]byte(raw), &patch)
	}
	out, _ := settings.Merge(settings.Default(s.defaultPort), patch)
	return out
}

func (s *Store) SaveSettings(v settings.Settings) error {
	_, err := s.DB.Exec(`INSERT INTO kv (key, value) VALUES ('settings', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, mustJSON(v))
	return err
}

// ---- key/value ----

// GetKV returns a stored value. With secret, the value is decrypted (see SetKV).
func (s *Store) GetKV(key string, secret bool) (string, bool) {
	var v string
	if err := s.DB.QueryRow(`SELECT value FROM kv WHERE key = ?`, key).Scan(&v); err != nil {
		return "", false
	}
	if !secret {
		return v, true
	}
	plain, err := s.box.Decrypt(v)
	if err != nil { // wrong SECRET_KEY: treat as unset
		return "", false
	}
	return plain, true
}

// SetKV stores a value. With secret, it is encrypted with SECRET_KEY, like destination credentials.
func (s *Store) SetKV(key, value string, secret bool) error {
	if secret {
		value = s.box.Encrypt(value)
	}
	_, err := s.DB.Exec(`INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

func (s *Store) DeleteKV(key string) error {
	_, err := s.DB.Exec(`DELETE FROM kv WHERE key = ?`, key)
	return err
}

// ---- destinations ----

const destCols = `id, name, kind, enabled, config, secrets, created_at, updated_at`

func (s *Store) scanDestination(row interface{ Scan(...any) error }) (*DestinationRecord, error) {
	var d DestinationRecord
	var enabled int
	var cfg, enc string
	if err := row.Scan(&d.ID, &d.Name, &d.Kind, &enabled, &cfg, &enc, &d.CreatedAt, &d.UpdatedAt); err != nil {
		return nil, err
	}
	d.Enabled = enabled != 0
	d.Config = map[string]any{}
	_ = json.Unmarshal([]byte(cfg), &d.Config)
	if d.Config == nil {
		d.Config = map[string]any{}
	}
	stored := map[string]string{}
	_ = json.Unmarshal([]byte(enc), &stored)
	d.Secrets = map[string]string{}
	for k, v := range stored {
		if plain, err := s.box.Decrypt(v); err == nil { // wrong SECRET_KEY: treat as unset
			d.Secrets[k] = plain
		}
	}
	return &d, nil
}

func (s *Store) ListDestinations() ([]*DestinationRecord, error) {
	rows, err := s.DB.Query(`SELECT ` + destCols + ` FROM destinations ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*DestinationRecord{}
	for rows.Next() {
		d, err := s.scanDestination(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// GetDestination returns nil when there is no such destination.
func (s *Store) GetDestination(id string) (*DestinationRecord, error) {
	d, err := s.scanDestination(s.DB.QueryRow(`SELECT `+destCols+` FROM destinations WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return d, err
}

type SaveDestination struct {
	ID      string
	Name    string
	Kind    string
	Enabled bool
	Config  map[string]any
	// Secrets: a value sets it, nil clears it, and a missing key keeps the stored value (the UI never
	// receives secrets, so an empty field means "unchanged").
	Secrets map[string]*string
}

// SaveDestination inserts or updates and returns the id.
func (s *Store) SaveDestination(d SaveDestination) (string, error) {
	now := nowMs()
	var existing *DestinationRecord
	if d.ID != "" {
		var err error
		if existing, err = s.GetDestination(d.ID); err != nil {
			return "", err
		}
	}
	merged := map[string]string{}
	if existing != nil {
		for k, v := range existing.Secrets {
			merged[k] = v
		}
	}
	for k, v := range d.Secrets {
		if v == nil {
			delete(merged, k)
		} else if *v != "" {
			merged[k] = *v
		}
	}
	enc := map[string]string{}
	for k, v := range merged {
		enc[k] = s.box.Encrypt(v)
	}
	if existing != nil {
		_, err := s.DB.Exec(`UPDATE destinations SET name=?, kind=?, enabled=?, config=?, secrets=?, updated_at=? WHERE id=?`,
			d.Name, d.Kind, boolInt(d.Enabled), mustJSON(d.Config), mustJSON(enc), max(now, existing.UpdatedAt+1), existing.ID)
		return existing.ID, err
	}
	id := d.ID
	if id == "" {
		id = uuid.NewString()
	}
	_, err := s.DB.Exec(`INSERT INTO destinations (`+destCols+`) VALUES (?,?,?,?,?,?,?,?)`,
		id, d.Name, d.Kind, boolInt(d.Enabled), mustJSON(d.Config), mustJSON(enc), now, now)
	return id, err
}

func (s *Store) DeleteDestination(id string) error {
	_, err := s.DB.Exec(`DELETE FROM destinations WHERE id = ?`, id)
	return err
}

// ---- routes ----

func (s *Store) ListRoutes() ([]RouteRule, error) {
	rows, err := s.DB.Query(`SELECT id, name, enabled, match, destination_ids, stop FROM routes ORDER BY position, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RouteRule{}
	for rows.Next() {
		var r RouteRule
		var enabled, stop int
		var match, ids string
		if err := rows.Scan(&r.ID, &r.Name, &enabled, &match, &ids, &stop); err != nil {
			return nil, err
		}
		r.Enabled, r.Stop = enabled != 0, stop != 0
		_ = json.Unmarshal([]byte(match), &r.Match)
		for _, l := range []*[]string{&r.Match.Senders, &r.Match.SenderDomains, &r.Match.RecipientDomains} {
			if *l == nil {
				*l = []string{}
			}
		}
		r.DestinationIDs = jsonList(ids)
		out = append(out, r)
	}
	return out, rows.Err()
}

// ReplaceRoutes replaces the whole ordered rule list (the UI edits it as one table). IDs are ignored.
func (s *Store) ReplaceRoutes(rules []RouteRule) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM routes`); err != nil {
		return err
	}
	for i, r := range rules {
		if _, err := tx.Exec(`INSERT INTO routes (position, name, enabled, match, destination_ids, stop) VALUES (?,?,?,?,?,?)`,
			i, r.Name, boolInt(r.Enabled), mustJSON(r.Match), mustJSON(r.DestinationIDs), boolInt(r.Stop)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ---- relay users ----

func (s *Store) ListRelayUsers() ([]RelayUser, error) {
	rows, err := s.DB.Query(`SELECT id, username, note, created_at, last_used_at FROM relay_users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RelayUser{}
	for rows.Next() {
		var u RelayUser
		var last sql.NullInt64
		if err := rows.Scan(&u.ID, &u.Username, &u.Note, &u.CreatedAt, &last); err != nil {
			return nil, err
		}
		if last.Valid {
			u.LastUsedAt = &last.Int64
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// RelayUserHash returns the user's id and password hash; ok is false when there is no such user.
func (s *Store) RelayUserHash(username string) (id int64, hash string, ok bool) {
	err := s.DB.QueryRow(`SELECT id, password_hash FROM relay_users WHERE username = ?`, username).Scan(&id, &hash)
	return id, hash, err == nil
}

func (s *Store) AddRelayUser(username, passwordHash, note string) error {
	_, err := s.DB.Exec(`INSERT INTO relay_users (username, password_hash, note, created_at) VALUES (?,?,?,?)`, username, passwordHash, note, nowMs())
	return err
}

func (s *Store) SetRelayUserPassword(id int64, passwordHash string) error {
	_, err := s.DB.Exec(`UPDATE relay_users SET password_hash = ? WHERE id = ?`, passwordHash, id)
	return err
}

func (s *Store) TouchRelayUser(id int64) {
	_, _ = s.DB.Exec(`UPDATE relay_users SET last_used_at = ? WHERE id = ?`, nowMs(), id)
}

func (s *Store) DeleteRelayUser(id int64) error {
	_, err := s.DB.Exec(`DELETE FROM relay_users WHERE id = ?`, id)
	return err
}

// ---- messages ----

const msgCols = `id, created_at, updated_at, client_ip, helo, auth_user, mail_from, send_as, rcpt_to, header_from,
  subject, message_id, size, status, attempts, last_error, destinations`

func scanMessage(row interface{ Scan(...any) error }) (*MessageRow, error) {
	var m MessageRow
	var authUser, lastError sql.NullString
	var rcpt, dests string
	if err := row.Scan(&m.ID, &m.CreatedAt, &m.UpdatedAt, &m.ClientIP, &m.Helo, &authUser, &m.MailFrom, &m.SendAs, &rcpt,
		&m.HeaderFrom, &m.Subject, &m.MessageID, &m.Size, &m.Status, &m.Attempts, &lastError, &dests); err != nil {
		return nil, err
	}
	if authUser.Valid {
		m.AuthUser = &authUser.String
	}
	if lastError.Valid {
		m.LastError = &lastError.String
	}
	m.RcptTo, m.Destinations = jsonList(rcpt), jsonList(dests)
	return &m, nil
}

func (s *Store) SpoolPath(id string) string { return filepath.Join(s.spoolDir, id+".eml") }

// ReadBody returns nil when the body is not stored.
func (s *Store) ReadBody(id string) []byte {
	if strings.ContainsAny(id, `/\`) || id == "" {
		return nil
	}
	b, err := os.ReadFile(s.SpoolPath(id))
	if err != nil {
		return nil
	}
	return b
}

func (s *Store) DeleteBody(id string) {
	if strings.ContainsAny(id, `/\`) || id == "" {
		return
	}
	_ = os.Remove(s.SpoolPath(id))
}

// InsertMessage stores an accepted message (CreatedAt, UpdatedAt and Attempts are set here) with one queued
// delivery per destination when its status is queued. body may be nil (rejected messages).
func (s *Store) InsertMessage(m MessageRow, body []byte) (*MessageRow, error) {
	now := nowMs()
	if body != nil {
		if err := os.WriteFile(s.SpoolPath(m.ID), body, 0o600); err != nil {
			return nil, err
		}
	}
	fail := func(err error) (*MessageRow, error) {
		if body != nil {
			s.DeleteBody(m.ID)
		}
		return nil, err
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return fail(err)
	}
	defer tx.Rollback()
	if m.RcptTo == nil {
		m.RcptTo = []string{}
	}
	if m.Destinations == nil {
		m.Destinations = []string{}
	}
	if _, err := tx.Exec(`INSERT INTO messages (id, created_at, updated_at, client_ip, helo, auth_user, mail_from, send_as, rcpt_to, header_from,
		subject, message_id, size, status, destinations, last_error) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		m.ID, now, now, m.ClientIP, m.Helo, m.AuthUser, m.MailFrom, m.SendAs, mustJSON(m.RcptTo), m.HeaderFrom, m.Subject,
		m.MessageID, m.Size, m.Status, mustJSON(m.Destinations), m.LastError); err != nil {
		return fail(err)
	}
	if m.Status == StatusQueued {
		for _, d := range m.Destinations {
			if _, err := tx.Exec(`INSERT INTO deliveries (message_id, destination_id, status, next_attempt_at) VALUES (?,?,?,?)`, m.ID, d, StatusQueued, now); err != nil {
				return fail(err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return fail(err)
	}
	row, err := s.GetMessage(m.ID)
	if err != nil || row == nil {
		return nil, fmt.Errorf("message %s not found after insert: %v", m.ID, err)
	}
	s.publish("message", row)
	return row, nil
}

// GetMessage returns nil when there is no such message.
func (s *Store) GetMessage(id string) (*MessageRow, error) {
	m, err := scanMessage(s.DB.QueryRow(`SELECT `+msgCols+` FROM messages WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return m, err
}

type MessageFilter struct {
	Status string
	Q      string
	Since  int64
	Until  int64
	Before string
	Limit  int
}

func likePattern(q string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return "%" + r.Replace(q) + "%"
}

func clamp(v, lo, hi, fallback int) int {
	if v == 0 {
		v = fallback
	}
	return min(max(v, lo), hi)
}

func (s *Store) ListMessages(f MessageFilter) ([]*MessageRow, error) {
	var where []string
	var params []any
	if f.Status != "" {
		where = append(where, "status = ?")
		params = append(params, f.Status)
	}
	if f.Q != "" {
		like := likePattern(f.Q)
		where = append(where, `(mail_from LIKE ? ESCAPE '\' OR rcpt_to LIKE ? ESCAPE '\' OR subject LIKE ? ESCAPE '\' OR client_ip LIKE ? ESCAPE '\' OR id = ? OR message_id LIKE ? ESCAPE '\')`)
		params = append(params, like, like, like, like, f.Q, like)
	}
	if f.Since != 0 {
		where = append(where, "created_at >= ?")
		params = append(params, f.Since)
	}
	if f.Until != 0 {
		where = append(where, "created_at <= ?")
		params = append(params, f.Until)
	}
	if f.Before != "" {
		where = append(where, "id < ?")
		params = append(params, f.Before)
	}
	q := `SELECT ` + msgCols + ` FROM messages`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += fmt.Sprintf(" ORDER BY id DESC LIMIT %d", clamp(f.Limit, 1, 500, 50))
	rows, err := s.DB.Query(q, params...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*MessageRow{}
	for rows.Next() {
		m, err := scanMessage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) DeleteMessage(id string) error {
	if _, err := s.DB.Exec(`DELETE FROM messages WHERE id = ?`, id); err != nil {
		return err
	}
	s.DeleteBody(id)
	return nil
}

func scanDeliveries(rows *sql.Rows) ([]DeliveryRow, error) {
	defer rows.Close()
	out := []DeliveryRow{}
	for rows.Next() {
		var d DeliveryRow
		var lastError, upstream sql.NullString
		if err := rows.Scan(&d.MessageID, &d.DestinationID, &d.Status, &d.Attempts, &d.NextAttemptAt, &lastError, &upstream); err != nil {
			return nil, err
		}
		if lastError.Valid {
			d.LastError = &lastError.String
		}
		if upstream.Valid {
			d.UpstreamID = &upstream.String
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

const deliveryCols = `message_id, destination_id, status, attempts, next_attempt_at, last_error, upstream_id`

func (s *Store) ListDeliveries(messageID string) ([]DeliveryRow, error) {
	rows, err := s.DB.Query(`SELECT `+deliveryCols+` FROM deliveries WHERE message_id = ?`, messageID)
	if err != nil {
		return nil, err
	}
	return scanDeliveries(rows)
}

func (s *Store) ListAttempts(messageID string) ([]AttemptRow, error) {
	rows, err := s.DB.Query(`SELECT id, message_id, destination_id, at, ok, code, detail, duration_ms FROM attempts WHERE message_id = ? ORDER BY id`, messageID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AttemptRow{}
	for rows.Next() {
		var a AttemptRow
		var ok int
		if err := rows.Scan(&a.ID, &a.MessageID, &a.DestinationID, &a.At, &ok, &a.Code, &a.Detail, &a.DurationMs); err != nil {
			return nil, err
		}
		a.OK = ok != 0
		out = append(out, a)
	}
	return out, rows.Err()
}

// ClaimDue atomically moves up to limit due deliveries from queued/retrying to sending and returns them.
func (s *Store) ClaimDue(limit int) ([]DeliveryRow, error) {
	now := nowMs()
	tx, err := s.DB.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`SELECT `+deliveryCols+` FROM deliveries WHERE status IN ('queued','retrying') AND next_attempt_at <= ?
		ORDER BY next_attempt_at LIMIT ?`, now, limit)
	if err != nil {
		return nil, err
	}
	due, err := scanDeliveries(rows)
	if err != nil {
		return nil, err
	}
	for i := range due {
		if _, err := tx.Exec(`UPDATE deliveries SET status = 'sending' WHERE message_id = ? AND destination_id = ?`, due[i].MessageID, due[i].DestinationID); err != nil {
			return nil, err
		}
		due[i].Status = StatusSending
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, d := range due {
		if !seen[d.MessageID] {
			seen[d.MessageID] = true
			s.RefreshMessageStatus(d.MessageID)
		}
	}
	return due, nil
}

// ResetSending puts deliveries stuck in "sending" (after a crash) back in the queue.
func (s *Store) ResetSending() error {
	rows, err := s.DB.Query(`SELECT DISTINCT message_id FROM deliveries WHERE status = 'sending'`)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if _, err := s.DB.Exec(`UPDATE deliveries SET status = 'retrying', next_attempt_at = ? WHERE status = 'sending'`, nowMs()); err != nil {
		return err
	}
	for _, id := range ids {
		s.RefreshMessageStatus(id)
	}
	return nil
}

type NextState struct {
	Status        string
	NextAttemptAt int64
	LastError     *string
	UpstreamID    *string
}

// RecordAttempt logs one delivery attempt, updates the delivery and returns the refreshed message.
func (s *Store) RecordAttempt(a AttemptRow, next NextState) (*MessageRow, error) {
	detail := a.Detail
	if len(detail) > 4000 {
		detail = truncateRunes(detail, 4000)
	}
	if _, err := s.DB.Exec(`INSERT INTO attempts (message_id, destination_id, at, ok, code, detail, duration_ms) VALUES (?,?,?,?,?,?,?)`,
		a.MessageID, a.DestinationID, a.At, boolInt(a.OK), a.Code, detail, a.DurationMs); err != nil {
		return nil, err
	}
	if _, err := s.DB.Exec(`UPDATE deliveries SET status = ?, attempts = attempts + 1, next_attempt_at = ?, last_error = ?, upstream_id = COALESCE(?, upstream_id)
		WHERE message_id = ? AND destination_id = ?`, next.Status, next.NextAttemptAt, next.LastError, next.UpstreamID, a.MessageID, a.DestinationID); err != nil {
		return nil, err
	}
	return s.RefreshMessageStatus(a.MessageID), nil
}

// RetryMessage re-queues failed (or retrying) deliveries of a message for one more round of attempts.
func (s *Store) RetryMessage(id string) (bool, error) {
	res, err := s.DB.Exec(`UPDATE deliveries SET status = 'queued', attempts = 0, next_attempt_at = ?
		WHERE message_id = ? AND status IN ('failed','retrying')`, nowMs(), id)
	if err != nil {
		return false, err
	}
	s.RefreshMessageStatus(id)
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// RefreshMessageStatus recomputes the message's overall status from its deliveries and broadcasts it.
func (s *Store) RefreshMessageStatus(id string) *MessageRow {
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	ds, err := s.ListDeliveries(id)
	if err == nil && len(ds) > 0 {
		has := func(st string) bool {
			for _, d := range ds {
				if d.Status == st {
					return true
				}
			}
			return false
		}
		every := func(st string) bool {
			for _, d := range ds {
				if d.Status != st {
					return false
				}
			}
			return true
		}
		attempts := 0
		var errs []string
		for _, d := range ds {
			attempts += d.Attempts
			if d.LastError != nil && *d.LastError != "" {
				errs = append(errs, *d.LastError)
			}
		}
		var status string
		switch {
		case has(StatusSending):
			status = StatusSending
		case has(StatusRetrying) || has(StatusQueued):
			status = StatusQueued
			if attempts > 0 {
				status = StatusRetrying
			}
		case every(StatusSent):
			status = StatusSent
		case every(StatusFailed):
			status = StatusFailed
		default:
			status = StatusPartial
		}
		var lastError *string
		if status != StatusSent && len(errs) > 0 {
			v := strings.Join(errs, " | ")
			lastError = &v
		}
		_, _ = s.DB.Exec(`UPDATE messages SET status = ?, attempts = ?, last_error = ?, updated_at = ? WHERE id = ?`, status, attempts, lastError, nowMs(), id)
	}
	row, _ := s.GetMessage(id)
	if row != nil {
		s.publish("message", row)
	}
	return row
}

// Stats counts messages per status created since the given time (ms).
func (s *Store) Stats(since int64) (map[string]int, error) {
	rows, err := s.DB.Query(`SELECT status, COUNT(*) FROM messages WHERE created_at >= ? GROUP BY status`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return nil, err
		}
		out[st] = n
	}
	return out, rows.Err()
}

type LastAttempt struct {
	At     int64  `json:"at"`
	OK     bool   `json:"ok"`
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// LastAttemptByDestination returns the most recent attempt per destination id.
func (s *Store) LastAttemptByDestination() (map[string]LastAttempt, error) {
	rows, err := s.DB.Query(`SELECT a.destination_id, a.at, a.ok, a.code, a.detail FROM attempts a
		JOIN (SELECT destination_id, MAX(id) AS id FROM attempts GROUP BY destination_id) l ON l.id = a.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]LastAttempt{}
	for rows.Next() {
		var id string
		var l LastAttempt
		var ok int
		if err := rows.Scan(&id, &l.At, &ok, &l.Code, &l.Detail); err != nil {
			return nil, err
		}
		l.OK = ok != 0
		out[id] = l
	}
	return out, rows.Err()
}

func (s *Store) PendingDeliveries() (int, error) {
	var n int
	err := s.DB.QueryRow(`SELECT COUNT(*) FROM deliveries WHERE status IN ('queued','sending','retrying')`).Scan(&n)
	return n, err
}

// ---- events ----

// AddEvent logs a system event and broadcasts it. data may be nil.
func (s *Store) AddEvent(level, typ, message string, data any) EventRow {
	at := nowMs()
	var raw any
	if data != nil {
		raw = mustJSON(data)
	}
	ev := EventRow{At: at, Level: level, Type: typ, Message: message, Data: data}
	if res, err := s.DB.Exec(`INSERT INTO events (at, level, type, message, data) VALUES (?,?,?,?,?)`, at, level, typ, message, raw); err == nil {
		ev.ID, _ = res.LastInsertId()
	}
	s.publish("event", ev)
	return ev
}

type EventFilter struct {
	AfterID  *int64
	BeforeID *int64
	Level    string
	Q        string
	Limit    int
}

func (s *Store) ListEvents(f EventFilter) ([]EventRow, error) {
	var where []string
	var params []any
	if f.AfterID != nil {
		where = append(where, "id > ?")
		params = append(params, *f.AfterID)
	}
	if f.BeforeID != nil {
		where = append(where, "id < ?")
		params = append(params, *f.BeforeID)
	}
	if f.Level != "" {
		where = append(where, "level = ?")
		params = append(params, f.Level)
	}
	if f.Q != "" {
		where = append(where, "(message LIKE ? OR type LIKE ?)")
		params = append(params, "%"+f.Q+"%", "%"+f.Q+"%")
	}
	order := "DESC"
	if f.AfterID != nil {
		order = "ASC"
	}
	q := `SELECT id, at, level, type, message, data FROM events`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += fmt.Sprintf(" ORDER BY id %s LIMIT %d", order, clamp(f.Limit, 1, 1000, 100))
	rows, err := s.DB.Query(q, params...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []EventRow{}
	for rows.Next() {
		var e EventRow
		var data sql.NullString
		if err := rows.Scan(&e.ID, &e.At, &e.Level, &e.Type, &e.Message, &data); err != nil {
			return nil, err
		}
		if data.Valid && json.Valid([]byte(data.String)) {
			e.Data = json.RawMessage(data.String)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// Purge deletes finished messages and events older than the retention settings. Returns the number of
// messages deleted.
func (s *Store) Purge(st settings.Settings) (int, error) {
	cutoff := nowMs() - int64(st.Retention.MessagesDays)*86_400_000
	rows, err := s.DB.Query(`SELECT id FROM messages WHERE created_at < ? AND status NOT IN ('queued','sending','retrying')`, cutoff)
	if err != nil {
		return 0, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	for _, id := range ids {
		if err := s.DeleteMessage(id); err != nil {
			return 0, err
		}
	}
	_, err = s.DB.Exec(`DELETE FROM events WHERE at < ?`, nowMs()-int64(st.Retention.EventsDays)*86_400_000)
	return len(ids), err
}

func truncateRunes(s string, n int) string {
	i := 0
	for pos := range s {
		if i == n {
			return s[:pos]
		}
		i++
	}
	return s
}
