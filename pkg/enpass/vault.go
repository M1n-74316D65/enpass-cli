package enpass

import (
	"database/sql"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	// sqlcipher is necessary for sqlite crypto support
	_ "github.com/mutecomm/go-sqlcipher"
	"github.com/pkg/errors"
	"github.com/sirupsen/logrus"
)

const (
	// filename of the sqlite vault file
	vaultFileName = "vault.enpassdb"
	// contains info about your vault
	vaultInfoFileName = "vault.json"
)

// Vault : vault is the container object for vault-related operations
type Vault struct {
	// Logger : the logger instance
	logger logrus.Logger

	// settings for filtering entries
	FilterFields []string
	FilterAnd    bool
	FilterExact  bool

	// vault.enpassdb : SQLCipher database
	databaseFilename string

	// vault.json
	vaultInfoFilename string

	// <uuid>.enpassattach : SQLCipher database files for attachments >1KB
	//attachments []string

	// pointer to our opened database
	db *sql.DB

	// vault.json : contains info about your vault for synchronizing
	vaultInfo VaultInfo
}

type VaultCredentials struct {
	KeyfilePath string
	Password    string
	DBKey       []byte
}

func (credentials *VaultCredentials) IsComplete() bool {
	return credentials.Password != "" || len(credentials.DBKey) > 0
}

// SetLogOutput redirects the vault's internal logger output (e.g., to io.Discard
// while an interactive TUI owns the terminal).
func (v *Vault) SetLogOutput(w io.Writer) {
	if v == nil || w == nil {
		return
	}
	v.logger.SetOutput(w)
}

// NewVault : Create new instance of vault and load vault info
func NewVault(vaultPath string, logLevel logrus.Level) (*Vault, error) {
	v := Vault{
		logger:       *logrus.New(),
		FilterFields: []string{"title", "subtitle"},
	}
	v.logger.SetLevel(logLevel)

	if vaultPath == "" {
		return nil, errors.New("empty vault path provided")
	}

	if resolved, err := filepath.EvalSymlinks(vaultPath); err == nil && resolved != "" {
		vaultPath = resolved
	}
	v.databaseFilename = filepath.Join(vaultPath, vaultFileName)
	v.vaultInfoFilename = filepath.Join(vaultPath, vaultInfoFileName)
	v.logger.Debug("checking provided vault paths")
	if err := v.checkPaths(); err != nil {
		return nil, err
	}

	v.logger.Debug("loading vault info")
	var err error
	v.vaultInfo, err = v.loadVaultInfo()
	if err != nil {
		return nil, errors.Wrap(err, "could not load vault info")
	}

	v.logger.
		WithField("db_path", vaultFileName).
		WithField("info_path", vaultInfoFileName).
		Debug("initialized paths")

	return &v, nil
}

// VaultInfo returns the metadata loaded from vault.json.
func (v *Vault) VaultInfo() VaultInfo {
	return v.vaultInfo
}

// ModTime returns the most recent modification time of vault.json and vault.enpassdb.
func (v *Vault) ModTime() (time.Time, error) {
	dbStat, err := os.Stat(v.databaseFilename)
	if err != nil {
		return time.Time{}, errors.Wrap(err, "could not stat vault database")
	}
	mod := dbStat.ModTime()
	if infoStat, err := os.Stat(v.vaultInfoFilename); err == nil && infoStat.ModTime().After(mod) {
		mod = infoStat.ModTime()
	}
	return mod, nil
}

func escapeSQLiteURIPath(path string) string {
	// Per SQLite URI filename rules, '?' and '#' must be percent-encoded.
	r := strings.NewReplacer("%", "%25", "?", "%3F", "#", "%23")
	return r.Replace(filepath.ToSlash(path))
}

func (v *Vault) openEncryptedDatabase(path string, dbKey []byte, readOnly bool) (err error) {
	if len(dbKey) < masterKeyLength/2 {
		return errors.Errorf("invalid database key length: %d", len(dbKey))
	}
	// The raw key for the sqlcipher database is given
	// by the first 64 characters of the hex-encoded key
	hexKey := hex.EncodeToString(dbKey)[:masterKeyLength]

	// Try SQLCipher v4 first (Enpass 6.8+), then fall back to v3 for older databases
	for _, cipherVersion := range []int{4, 3} {
		var dbName string
		if readOnly {
			// go-sqlcipher only honors mode=ro when the DSN uses the file: URI prefix.
			dbName = fmt.Sprintf(
				"file:%s?mode=ro&_busy_timeout=5000&_pragma_key=x'%s'&_pragma_cipher_compatibility=%d",
				escapeSQLiteURIPath(path),
				hexKey,
				cipherVersion,
			)
		} else {
			dbName = fmt.Sprintf(
				"file:%s?_busy_timeout=5000&_pragma_key=x'%s'&_pragma_cipher_compatibility=%d",
				escapeSQLiteURIPath(path),
				hexKey,
				cipherVersion,
			)
		}

		v.db, err = sql.Open("sqlite3", dbName)
		if err != nil {
			v.logger.WithError(err).WithField("cipher_version", cipherVersion).Debug("could not open database")
			continue
		}

		// Verify the database can actually be read (key/version is correct)
		var testResult int
		if err = v.db.QueryRow("SELECT count(*) FROM sqlite_master").Scan(&testResult); err != nil {
			v.logger.WithError(err).WithField("cipher_version", cipherVersion).Debug("could not query database")
			_ = v.db.Close()
			v.db = nil
			continue
		}

		v.logger.WithField("cipher_version", cipherVersion).Debug("successfully opened database")
		return nil
	}

	return errors.New("could not open database: invalid password or unsupported database version")
}

func (v *Vault) checkPaths() error {
	if _, err := os.Stat(v.databaseFilename); os.IsNotExist(err) {
		return errors.New("vault does not exist: " + v.databaseFilename)
	}

	if _, err := os.Stat(v.vaultInfoFilename); os.IsNotExist(err) {
		return errors.New("vault info file does not exist: " + v.vaultInfoFilename)
	}

	return nil
}

func (v *Vault) generateAndSetDBKey(credentials *VaultCredentials) error {
	if credentials.DBKey != nil {
		v.logger.Debug("skipping database key generation, already set")
		return nil
	}

	if credentials.Password == "" {
		return errors.New("empty vault password provided")
	}

	if credentials.KeyfilePath == "" && v.vaultInfo.HasKeyfile == 1 {
		return errors.New("you should specify a keyfile")
	} else if credentials.KeyfilePath != "" && v.vaultInfo.HasKeyfile == 0 {
		return errors.New("you are specifying an unnecessary keyfile")
	}

	v.logger.Debug("generating master password")
	masterPassword, err := v.generateMasterPassword([]byte(credentials.Password), credentials.KeyfilePath)
	if err != nil {
		return errors.Wrap(err, "could not generate vault unlock key")
	}
	defer clear(masterPassword)

	v.logger.Debug("extracting salt from database")
	keySalt, err := v.extractSalt()
	if err != nil {
		return errors.Wrap(err, "could not get master password salt")
	}

	v.logger.Debug("deriving decryption key")
	credentials.DBKey, err = v.deriveKey(masterPassword, keySalt)
	if err != nil {
		return errors.Wrap(err, "could not derive database key from master password")
	}

	return nil
}

// Open : setup a connection to the Enpass database. Call this before doing anything.
func (v *Vault) Open(credentials *VaultCredentials) error {
	return v.open(credentials, false)
}

// OpenReadOnly opens the Enpass database in SQLite read-only mode so long-running
// consumers (such as the SSH agent) do not contend with Enpass desktop sync writes.
func (v *Vault) OpenReadOnly(credentials *VaultCredentials) error {
	return v.open(credentials, true)
}

func (v *Vault) open(credentials *VaultCredentials, readOnly bool) error {
	v.logger.Debug("generating database key")
	if err := v.generateAndSetDBKey(credentials); err != nil {
		return errors.Wrap(err, "could not generate database key")
	}

	v.logger.Debug("opening encrypted database")
	if err := v.openEncryptedDatabase(v.databaseFilename, credentials.DBKey, readOnly); err != nil {
		return errors.Wrap(err, "could not open encrypted database")
	}

	var tableName string
	err := v.db.QueryRow(`
		SELECT name
		FROM sqlite_master
		WHERE type='table' AND name='item'
	`).Scan(&tableName)
	if err != nil {
		v.Close()
		return errors.Wrap(err, "could not connect to database")
	} else if tableName != "item" {
		v.Close()
		return errors.New("could not connect to database")
	}

	return nil
}

// Close : close the connection to the underlying database. Always call this in the end.
func (v *Vault) Close() {
	if v.db != nil {
		err := v.db.Close()
		v.db = nil
		v.logger.WithError(err).Debug("closed vault")
	}
}

// GetItemTags returns all active tags (stored in Enpass's folder / folder_items tables)
// grouped by item UUID.
func (v *Vault) GetItemTags() (map[string][]string, error) {
	if v.db == nil {
		return nil, errors.New("vault is not initialized")
	}

	rows, err := v.db.Query(`
		SELECT fi.item_uuid, f.title
		FROM folder_items fi
		INNER JOIN folder f ON f.uuid = fi.folder_uuid
		WHERE fi.deleted = 0 AND f.deleted = 0
		ORDER BY fi.item_uuid, f.title
	`)
	if err != nil {
		return nil, errors.Wrap(err, "could not retrieve item tags from database")
	}
	defer rows.Close()

	tags := make(map[string][]string)
	for rows.Next() {
		var itemUUID, title string
		if err := rows.Scan(&itemUUID, &title); err != nil {
			return nil, errors.Wrap(err, "could not read item tag from database")
		}
		if title != "" {
			tags[itemUUID] = append(tags[itemUUID], title)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Wrap(err, "error iterating item tags")
	}
	return tags, nil
}

// GetEntries : return the cardType entries in the Enpass database filtered by filters.
// Note: Each item in Enpass can have multiple fields (e.g., email accounts have
// login, incoming server, outgoing server fields). This function deduplicates
// by UUID, preferring the sensitive field (typically the password).
func (v *Vault) GetEntries(cardType string, filters []string) ([]Card, error) {
	if v.db == nil {
		return nil, errors.New("vault is not initialized")
	}

	rows, err := v.executeEntryQuery(cardType, filters)
	if err != nil {
		return nil, errors.Wrap(err, "could not retrieve cards from database")
	}
	defer rows.Close()

	// Use a map to deduplicate cards by UUID while preserving query order.
	cardMap := make(map[string]Card)
	order := make([]string, 0)

	for rows.Next() {
		var card Card

		// read the database columns into Card object
		if err := rows.Scan(
			&card.UUID, &card.Type, &card.CreatedAt, &card.UpdatedAt, &card.Title,
			&card.Subtitle, &card.Note, &card.Trashed, &card.Archived, &card.Deleted, &card.Category,
			&card.Label, &card.value, &card.itemKey, &card.LastUsed, &card.Sensitive, &card.Icon,
		); err != nil {
			return nil, errors.Wrap(err, "could not read card from database")
		}

		card.RawValue = card.value

		// Deduplicate by UUID: prefer sensitive fields (passwords) over non-sensitive ones
		if existing, found := cardMap[card.UUID]; found {
			// Keep the new card if it's sensitive and the existing one isn't
			if card.Sensitive && !existing.Sensitive {
				cardMap[card.UUID] = card
			}
			// Otherwise keep the existing card
		} else {
			cardMap[card.UUID] = card
			order = append(order, card.UUID)
		}
	}

	if err := rows.Err(); err != nil {
		return nil, errors.Wrap(err, "error iterating database rows")
	}

	// Convert map to slice in deterministic query order.
	cards := make([]Card, 0, len(order))
	for _, id := range order {
		cards = append(cards, cardMap[id])
	}

	return cards, nil
}

// GetAllFields returns every itemfield row matching the filters, without
// deduplicating by item UUID. Each returned Card represents a single field
// (e.g. username, email, password) belonging to an entry. Use this when the
// caller wants to display or operate on multiple fields per entry; use
// GetEntries when the caller wants one Card per entry.
func (v *Vault) GetAllFields(cardType string, filters []string) ([]Card, error) {
	if v.db == nil {
		return nil, errors.New("vault is not initialized")
	}

	rows, err := v.executeEntryQuery(cardType, filters)
	if err != nil {
		return nil, errors.Wrap(err, "could not retrieve cards from database")
	}
	defer rows.Close()

	cards := make([]Card, 0)
	for rows.Next() {
		var card Card
		if err := rows.Scan(
			&card.UUID, &card.Type, &card.CreatedAt, &card.UpdatedAt, &card.Title,
			&card.Subtitle, &card.Note, &card.Trashed, &card.Archived, &card.Deleted, &card.Category,
			&card.Label, &card.value, &card.itemKey, &card.LastUsed, &card.Sensitive, &card.Icon,
		); err != nil {
			return nil, errors.Wrap(err, "could not read card from database")
		}
		card.RawValue = card.value
		cards = append(cards, card)
	}

	if err := rows.Err(); err != nil {
		return nil, errors.Wrap(err, "error iterating database rows")
	}

	return cards, nil
}

// GetAllItemsWithFields returns every active item together with its active fields
// using a LEFT JOIN so items without itemfield rows (e.g. note-only or attachment-only
// items) are still returned once with empty field attributes.
func (v *Vault) GetAllItemsWithFields() ([]Card, error) {
	if v.db == nil {
		return nil, errors.New("vault is not initialized")
	}

	rows, err := v.db.Query(`
		SELECT item.uuid, COALESCE(itemfield.type, ''), item.created_at,
		       COALESCE(item.field_updated_at, 0), item.title,
		       COALESCE(item.subtitle, ''), COALESCE(item.note, ''),
		       item.trashed, item.archived, item.deleted, COALESCE(item.category, ''),
		       COALESCE(itemfield.label, ''), COALESCE(itemfield.value, ''),
		       item.key, COALESCE(item.last_used, 0),
		       COALESCE(itemfield.sensitive, 0), COALESCE(item.icon, '')
		FROM item
		LEFT JOIN itemfield ON item.uuid = itemfield.item_uuid AND itemfield.deleted = 0
		WHERE item.deleted = 0
		ORDER BY item.uuid, itemfield.orde
	`)
	if err != nil {
		return nil, errors.Wrap(err, "could not retrieve items from database")
	}
	defer rows.Close()

	cards := make([]Card, 0)
	for rows.Next() {
		var card Card
		var sensitiveInt int
		if err := rows.Scan(
			&card.UUID, &card.Type, &card.CreatedAt, &card.UpdatedAt, &card.Title,
			&card.Subtitle, &card.Note, &card.Trashed, &card.Archived, &card.Deleted, &card.Category,
			&card.Label, &card.value, &card.itemKey, &card.LastUsed, &sensitiveInt, &card.Icon,
		); err != nil {
			return nil, errors.Wrap(err, "could not read item from database")
		}
		card.Sensitive = sensitiveInt != 0
		card.RawValue = card.value
		cards = append(cards, card)
	}

	if err := rows.Err(); err != nil {
		return nil, errors.Wrap(err, "error iterating item rows")
	}

	return cards, nil
}

func (v *Vault) GetEntry(cardType string, filters []string, unique bool) (*Card, error) {
	cards, err := v.GetEntries(cardType, filters)
	if err != nil {
		return nil, errors.Wrap(err, "could not retrieve cards")
	}

	var ret *Card
	for _, card := range cards {
		if card.IsTrashed() || card.IsDeleted() {
			continue
		} else if ret == nil {
			ret = &card
		} else if unique {
			return nil, errors.New("multiple cards match that title")
		} else {
			break
		}
	}

	if ret == nil {
		return nil, errors.New("card not found")
	}

	return ret, nil
}

var allowedFilterFields = map[string]string{
	"title":           "item.title",
	"item.title":      "item.title",
	"subtitle":        "item.subtitle",
	"item.subtitle":   "item.subtitle",
	"note":            "item.note",
	"item.note":       "item.note",
	"label":           "itemfield.label",
	"itemfield.label": "itemfield.label",
	"category":        "item.category",
	"item.category":   "item.category",
	"uuid":            "item.uuid",
	"item.uuid":       "item.uuid",
	"type":            "itemfield.type",
	"itemfield.type":  "itemfield.type",
}

func (v *Vault) executeEntryQuery(cardType string, filters []string) (*sql.Rows, error) {
	resolvedFields := make([]string, 0, len(v.FilterFields))
	for _, field := range v.FilterFields {
		col, ok := allowedFilterFields[strings.ToLower(strings.TrimSpace(field))]
		if !ok {
			return nil, errors.Errorf("invalid filter field %q", field)
		}
		resolvedFields = append(resolvedFields, col)
	}

	query := `
		SELECT uuid, type, created_at, field_updated_at, title,
		       subtitle, note, trashed, archived, item.deleted, category,
		       label, value, key, last_used, sensitive, item.icon
		FROM item
		INNER JOIN itemfield ON uuid = item_uuid
	`

	where := []string{"item.deleted = ?", "itemfield.deleted = ?"}
	values := []interface{}{0, 0}

	if cardType != "" {
		where = append(where, "type = ?")
		values = append(values, cardType)
	}

	filterWhere := []string{}
	for _, filter := range filters {
		fq := "(0"
		for _, col := range resolvedFields {
			if v.FilterExact {
				fq += " + (lower(" + col + ") = ?)"
			} else {
				fq += " + instr(lower(" + col + "), ?)"
			}
			values = append(values, strings.ToLower(filter))
		}
		fq += " > 0)"
		filterWhere = append(filterWhere, fq)
	}

	if v.FilterAnd {
		where = append(where, filterWhere...)
	} else if len(filterWhere) > 0 {
		where = append(where, "("+strings.Join(filterWhere, " OR ")+")")
	}

	query += " WHERE " + strings.Join(where, " AND ")
	// itemfield.orde is Enpass's per-entry display order (column name truncated
	// from "order" to dodge the SQL keyword). Ordering by it keeps section
	// headers and other fields in the order the user arranged them in the
	// Enpass UI — without this, SQLite returns rows in arbitrary insertion
	// order and sections (added later by edits) often drift to the end.
	// We group by item_uuid first so each entry's fields stay contiguous when
	// the grouping pass in the CLI builds entry views.
	query += " ORDER BY item.uuid, itemfield.orde"
	v.logger.Trace("query: ", query)
	return v.db.Query(query, values...)
}
