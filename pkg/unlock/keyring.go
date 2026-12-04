package unlock

// KeyringStore abstracts OS-native secret storage for derived Enpass DB keys.
type KeyringStore interface {
	Read() ([]byte, error)
	Write([]byte) error
	Clean() error
}
