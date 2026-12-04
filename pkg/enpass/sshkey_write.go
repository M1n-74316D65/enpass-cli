package enpass

import (
	"database/sql"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/pkg/errors"
)

const (
	// Custom field UIDs (Enpass uses >= 5000/6000 for user-defined fields that
	// carry their own label in itemfield.label).
	sshPrivateKeyFieldUID  = 6001
	sshPublicKeyFieldUID   = 6002
	sshFingerprintFieldUID = 6003
)

// SSHKeyEntryData holds the fields for storing an SSH key in Enpass.
type SSHKeyEntryData struct {
	Title         string
	PrivateKeyPEM string
	PublicKey     string
	Fingerprint   string
	Passphrase    string
	URL           string
	Tag           string
	Notes         string
}

// CreateSSHKeyEntry writes an SSH key entry into the vault using the stock
// login.default template (safe for Enpass 6.12 on macOS) plus custom fields
// for the encrypted Private Key, Public Key, and Fingerprint, and optionally
// links a tag in folder/folder_items.
func (v *Vault) CreateSSHKeyEntry(entry *SSHKeyEntryData) (string, error) {
	if v.db == nil {
		return "", errors.New("vault is not initialized")
	}
	if entry == nil {
		return "", errors.New("ssh key entry data is required")
	}
	if strings.TrimSpace(entry.Title) == "" {
		return "", errors.New("title is required")
	}
	if strings.TrimSpace(entry.PrivateKeyPEM) == "" {
		return "", errors.New("private key PEM is required")
	}

	entryUUID := uuid.New().String()
	now := time.Now().Unix()

	itemKey, err := NewItemKey()
	if err != nil {
		return "", err
	}
	defer clear(itemKey)

	encryptedPrivateKey, err := EncryptValueWithKey(entry.PrivateKeyPEM, entryUUID, itemKey)
	if err != nil {
		return "", errors.Wrap(err, "could not encrypt private key")
	}

	encryptedPassphrase := ""
	if entry.Passphrase != "" {
		encryptedPassphrase, err = EncryptValueWithKey(entry.Passphrase, entryUUID, itemKey)
		if err != nil {
			return "", errors.Wrap(err, "could not encrypt passphrase")
		}
	}

	tx, err := v.db.Begin()
	if err != nil {
		return "", errors.Wrap(err, "could not begin transaction")
	}
	defer tx.Rollback()

	itemColumns, err := tableColumns(tx, "item")
	if err != nil {
		return "", err
	}
	fieldColumns, err := tableColumns(tx, "itemfield")
	if err != nil {
		return "", err
	}

	err = insertRow(tx, "item", itemColumns, map[string]interface{}{
		"uuid":             entryUUID,
		"created_at":       now,
		"meta_updated_at":  now,
		"field_updated_at": now,
		"updated_at":       now,
		"title":            entry.Title,
		"subtitle":         entry.Fingerprint,
		"note":             entry.Notes,
		"icon":             loginIcon(entry.URL),
		"category":         loginCategory,
		"template":         loginTemplate,
		"auto_submit":      0,
		"favorite":         0,
		"trashed":          0,
		"archived":         0,
		"deleted":          0,
		"wearable":         0,
		"usage_count":      0,
		"last_used":        0,
		"form_data":        "",
		"extra":            "",
		"key":              itemKey,
	})
	if err != nil {
		return "", errors.Wrap(err, "could not insert ssh key item")
	}

	// Write stock login.default slots so Enpass renders the item cleanly.
	maxOrde := 0
	for _, field := range loginFields {
		if field.orde > maxOrde {
			maxOrde = field.orde
		}
		storedValue, plainValue := "", ""
		switch field.fieldType {
		case "password":
			if entry.Passphrase != "" {
				storedValue, plainValue = encryptedPassphrase, entry.Passphrase
			}
		case "url":
			if entry.URL != "" {
				storedValue, plainValue = entry.URL, entry.URL
			}
		}
		if err := insertTemplateField(tx, fieldColumns, entryUUID, field, storedValue, plainValue, now); err != nil {
			return "", errors.Wrapf(err, "could not insert %s template field", field.fieldType)
		}
	}

	// Custom SSH fields.
	customFields := []struct {
		uid         int
		label       string
		storedValue string
		plainValue  string
		sensitive   bool
	}{
		{
			uid:         sshPrivateKeyFieldUID,
			label:       "Private Key",
			storedValue: encryptedPrivateKey,
			plainValue:  entry.PrivateKeyPEM,
			sensitive:   true,
		},
		{
			uid:         sshPublicKeyFieldUID,
			label:       "Public Key",
			storedValue: entry.PublicKey,
			plainValue:  entry.PublicKey,
			sensitive:   false,
		},
		{
			uid:         sshFingerprintFieldUID,
			label:       "Fingerprint",
			storedValue: entry.Fingerprint,
			plainValue:  entry.Fingerprint,
			sensitive:   false,
		},
	}

	for i, cf := range customFields {
		if cf.plainValue == "" {
			continue
		}
		if err := insertCustomField(tx, fieldColumns, entryUUID, cf.uid, cf.label, "text", cf.storedValue, cf.plainValue, cf.sensitive, maxOrde+i+1, now); err != nil {
			return "", errors.Wrapf(err, "could not insert custom field %q", cf.label)
		}
	}

	if tag := strings.TrimSpace(entry.Tag); tag != "" {
		if err := linkItemTag(tx, entryUUID, tag, now); err != nil {
			return "", errors.Wrap(err, "could not link tag")
		}
	}

	if err := tx.Commit(); err != nil {
		return "", errors.Wrap(err, "could not commit transaction")
	}

	v.syncVaultInfo()
	v.logger.WithField("uuid", entryUUID).Debug("created ssh key entry")
	return entryUUID, nil
}

func insertCustomField(q sqlExecutor, fieldColumns map[string]bool, itemUUID string, uid int, label, fieldType, storedValue, plainValue string, sensitive bool, orde int, now int64) error {
	return insertRow(q, "itemfield", fieldColumns, map[string]interface{}{
		"item_uuid":                itemUUID,
		"item_field_uid":           uid,
		"label":                    label,
		"value":                    storedValue,
		"deleted":                  0,
		"sensitive":                boolToInt(sensitive),
		"historical":               1,
		"type":                     fieldType,
		"form_id":                  "",
		"updated_at":               now,
		"value_updated_at":         now,
		"orde":                     orde,
		"wearable":                 0,
		"history":                  "",
		"initial":                  "",
		"hash":                     valueHash(plainValue),
		"strength":                 -1,
		"algo_version":             1,
		"expiry":                   0,
		"excluded":                 0,
		"pwned_check_time":         now,
		"extra":                    "",
		"non_compliant":            0,
		"non_compliant_check_time": 0,
	})
}

func linkItemTag(tx *sql.Tx, itemUUID, tagTitle string, now int64) error {
	folderCols, err := tableColumns(tx, "folder")
	if err != nil {
		return err
	}
	folderItemCols, err := tableColumns(tx, "folder_items")
	if err != nil {
		return err
	}

	var folderUUID string
	err = tx.QueryRow(`
		SELECT uuid FROM folder
		WHERE lower(title) = lower(?) AND deleted = 0
		LIMIT 1
	`, tagTitle).Scan(&folderUUID)
	if errors.Is(err, sql.ErrNoRows) {
		folderUUID = uuid.New().String()
		if err := insertRow(tx, "folder", folderCols, map[string]interface{}{
			"uuid":        folderUUID,
			"title":       tagTitle,
			"icon":        "",
			"updated_at":  now,
			"deleted":     0,
			"parent_uuid": "",
			"extra":       "",
		}); err != nil {
			return errors.Wrap(err, "could not create tag folder")
		}
	} else if err != nil {
		return errors.Wrap(err, "could not look up tag folder")
	}

	return insertRow(tx, "folder_items", folderItemCols, map[string]interface{}{
		"folder_uuid": folderUUID,
		"item_uuid":   itemUUID,
		"updated_at":  now,
		"deleted":     0,
		"extra":       "",
	})
}
