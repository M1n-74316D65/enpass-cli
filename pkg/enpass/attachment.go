package enpass

import (
	"database/sql"
	"encoding/hex"
	"fmt"
	"path/filepath"

	"github.com/google/uuid"
	"github.com/pkg/errors"
)

const maxAttachmentBytes = 100 << 20 // 100 MiB

// Attachment represents one row of Enpass's `attachment` table.
// Attachments <= 1 KB are stored inline (`Internal == true`, payload in `Data`).
// Attachments > 1 KB are stored in `<vault_dir>/<UUID>.enpassattach` (`Internal == false`).
type Attachment struct {
	UUID     string
	ItemUUID string
	Name     string
	Size     int64
	MIME     string
	Internal bool
	password []byte
	data     []byte
}

// GetAttachments returns all non-deleted attachment records in the vault.
func (v *Vault) GetAttachments() ([]Attachment, error) {
	if v.db == nil {
		return nil, errors.New("vault is not initialized")
	}

	rows, err := v.db.Query(`
		SELECT uuid, item_uuid, name, size, mime, internal, password, data
		FROM attachment
		WHERE deleted = 0
		ORDER BY item_uuid, orde
	`)
	if err != nil {
		return nil, errors.Wrap(err, "could not query attachments")
	}
	defer rows.Close()

	var out []Attachment
	for rows.Next() {
		var (
			att      Attachment
			name     sql.NullString
			size     sql.NullInt64
			mime     sql.NullString
			internal int
		)
		if err := rows.Scan(
			&att.UUID, &att.ItemUUID, &name, &size,
			&mime, &internal, &att.password, &att.data,
		); err != nil {
			return nil, errors.Wrap(err, "could not scan attachment")
		}
		att.Name = name.String
		att.Size = size.Int64
		att.MIME = mime.String
		att.Internal = internal != 0
		out = append(out, att)
	}
	return out, rows.Err()
}

// ReadAttachment returns the raw bytes of an Enpass attachment.
// For inline attachments (`Internal == true`), it returns `att.data`.
// For external `.enpassattach` files (`Internal == false`), it opens the sibling
// SQLCipher database read-only using `att.password` and reads its payload blob.
func (v *Vault) ReadAttachment(att Attachment) ([]byte, error) {
	if att.Size > maxAttachmentBytes {
		return nil, errors.Errorf("attachment %q exceeds maximum allowed size (%d bytes)", att.Name, maxAttachmentBytes)
	}
	if att.Internal {
		if len(att.data) > maxAttachmentBytes {
			return nil, errors.Errorf("attachment %q exceeds maximum allowed size (%d bytes)", att.Name, maxAttachmentBytes)
		}
		out := make([]byte, len(att.data))
		copy(out, att.data)
		return out, nil
	}

	if _, err := uuid.Parse(att.UUID); err != nil {
		return nil, errors.Errorf("invalid attachment UUID %q", att.UUID)
	}
	if len(att.password) == 0 {
		return nil, errors.Errorf("attachment %q (%s) has no decryption key", att.Name, att.UUID)
	}

	vaultDir := filepath.Clean(filepath.Dir(v.databaseFilename))
	attachPath := filepath.Join(vaultDir, att.UUID+".enpassattach")
	if filepath.Dir(attachPath) != vaultDir {
		return nil, errors.Errorf("invalid attachment path %q", att.UUID)
	}

	hexKey := hex.EncodeToString(att.password)
	if len(hexKey) > masterKeyLength {
		hexKey = hexKey[:masterKeyLength]
	}

	for _, cipherVer := range []int{4, 3} {
		dsn := fmt.Sprintf(
			"file:%s?mode=ro&_busy_timeout=5000&_pragma_key=x'%s'&_pragma_cipher_compatibility=%d",
			escapeSQLiteURIPath(attachPath),
			hexKey,
			cipherVer,
		)
		db, err := sql.Open("sqlite3", dsn)
		if err != nil {
			continue
		}
		var payload []byte
		qerr := db.QueryRow("SELECT data FROM attachment WHERE uuid = ? LIMIT 1", att.UUID).Scan(&payload)
		if qerr != nil {
			// Fallback: single-row blob table.
			qerr = db.QueryRow("SELECT data FROM attachment LIMIT 1").Scan(&payload)
		}
		_ = db.Close()
		if qerr == nil {
			if len(payload) > maxAttachmentBytes {
				return nil, errors.Errorf("attachment %q exceeds maximum allowed size (%d bytes)", att.Name, maxAttachmentBytes)
			}
			return payload, nil
		}
	}

	return nil, errors.Errorf("could not decrypt external attachment %q (%s)", att.Name, attachPath)
}
