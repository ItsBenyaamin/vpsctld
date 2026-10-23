package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"sync"

	"golang.org/x/crypto/bcrypt"

	"vpscontroller/internal/atomicfile"
	"vpscontroller/internal/auth"
)

const (
	magic     = "VPSV"
	version   = 1
	bcryptCst = 12
	saltLen   = 16
	nonceLen  = 12
)

// ValidatePassword rejects the empty passphrase shared by Create, re-key and
// export. Open deliberately returns ErrWrongPassword for an empty attempt.
func ValidatePassword(password string) error {
	if password == "" {
		return errors.New("empty password")
	}
	return nil
}

var (
	ErrExists        = errors.New("vault already exists")
	ErrWrongPassword = errors.New("wrong password")
	ErrCorrupted     = errors.New("vault corrupted")
	ErrVersion       = errors.New("unsupported vault version")
	ErrNoVault       = errors.New("no vault — run vpsctl setup")
	ErrLocked        = errors.New("vault already open in another instance")
	ErrClosed        = errors.New("vault closed")
)

// Store is an open, locked vault. The inter-process lockfile is held from
// Create/Open until Close; Save is mutex-guarded for intra-process use.
type Store struct {
	mu     sync.Mutex
	path   string
	lock   *os.File
	key    []byte // 32B Argon2id key (zeroed on Close)
	gcm    cipher.AEAD
	salt   []byte
	bcHash []byte
	data   Data
	closed bool
}

// Create makes a new vault at path (fails ErrExists if present) and returns
// it locked. bcrypt cost 12; file written 0600 (spec §6.1).
func Create(path, password string) (*Store, error) {
	if err := ValidatePassword(password); err != nil {
		return nil, err
	}
	if _, err := os.Stat(path); err == nil {
		return nil, ErrExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	lock, err := acquireLock(path)
	if err != nil {
		return nil, err
	}
	s := &Store{
		path: path,
		lock: lock,
		data: Data{Profiles: []Profile{}, Sessions: []SessionRec{}},
	}
	ok := false
	// Any failure after acquiring the lock must release it (and zero the key).
	defer func() {
		if !ok {
			zero(s.key)
			_ = releaseLock(s.lock)
		}
	}()
	s.salt = make([]byte, saltLen)
	if _, err = rand.Read(s.salt); err != nil {
		return nil, err
	}
	if s.bcHash, err = bcrypt.GenerateFromPassword(bcryptInput(password), bcryptCst); err != nil {
		return nil, err
	}
	s.key = auth.KDF(password, s.salt)
	if s.gcm, err = newGCM(s.key); err != nil {
		return nil, err
	}
	if err = s.writeLocked(); err != nil {
		return nil, err
	}
	ok = true
	return s, nil
}

// Open unlocks an existing vault. Check order (plan Task 6): perms → version
// → lock → bcrypt → GCM, so a wrong password is reported before any
// decryption and a locked vault before any KDF work.
func Open(path, password string) (*Store, error) {
	fi, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNoVault
		}
		return nil, err
	}
	if err := checkPerms(path, fi); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	salt, bcHash, nonce, ct, err := parseHeader(b)
	if err != nil {
		return nil, err
	}
	lock, err := acquireLock(path)
	if err != nil {
		return nil, err
	}
	locked := true
	defer func() {
		if locked {
			_ = releaseLock(lock)
		}
	}()
	if bcrypt.CompareHashAndPassword(bcHash, bcryptInput(password)) != nil {
		return nil, ErrWrongPassword
	}
	key := auth.KDF(password, salt)
	gcm, err := newGCM(key)
	if err != nil {
		zero(key)
		return nil, err
	}
	pt, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		zero(key)
		return nil, ErrCorrupted
	}
	s := &Store{
		path:   path,
		lock:   lock,
		salt:   salt,
		bcHash: bcHash,
		key:    key,
		gcm:    gcm,
	}
	if err := json.Unmarshal(pt, &s.data); err != nil {
		zero(key)
		return nil, ErrCorrupted
	}
	locked = false
	return s, nil
}

// Data returns the live vault body; call Save to persist it.
func (s *Store) Data() *Data { return &s.data }

// ChangePassword re-keys the open vault: fresh salt, bcrypt hash and nonce
// salt, then rewrites the file. The caller already unlocked the store with
// the old password. An empty new password is rejected.
func (s *Store) ChangePassword(newPass string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	if err := ValidatePassword(newPass); err != nil {
		return err
	}
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	bcHash, err := bcrypt.GenerateFromPassword(bcryptInput(newPass), bcryptCst)
	if err != nil {
		return err
	}
	key := auth.KDF(newPass, salt)
	gcm, err := newGCM(key)
	if err != nil {
		zero(key)
		return err
	}
	zero(s.key)
	s.salt, s.bcHash, s.key, s.gcm = salt, bcHash, key, gcm
	return s.writeLocked()
}

// Save atomically rewrites the vault (temp file + rename, no .tmp left
// behind). Each save samples a fresh 96-bit random GCM nonce, so restoring or
// copying an older vault file cannot make later saves reuse a nonce.
func (s *Store) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	return s.writeLocked()
}

// Close zeroes the key material and releases the lockfile. Idempotent.
func (s *Store) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	zero(s.key)
	s.key = nil
	s.gcm = nil
	_ = releaseLock(s.lock)
	s.lock = nil
}

// writeLocked seals the body and replaces the file. Caller holds s.mu (or
// owns the store exclusively, as in Create).
func (s *Store) writeLocked() error {
	pt, err := json.Marshal(&s.data)
	if err != nil {
		return err
	}
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	ct := s.gcm.Seal(nil, nonce, pt, nil)
	buf := make([]byte, 0, 4+1+saltLen+2+len(s.bcHash)+nonceLen+len(ct))
	buf = append(buf, magic...)
	buf = append(buf, byte(version))
	buf = append(buf, s.salt...)
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(s.bcHash)))
	buf = append(buf, l[:]...)
	buf = append(buf, s.bcHash...)
	buf = append(buf, nonce...)
	buf = append(buf, ct...)
	return atomicWrite(s.path, buf)
}

// parseHeader splits magic ‖ ver ‖ salt ‖ bcryptLen ‖ bcrypt ‖ nonce ‖ ct.
func parseHeader(b []byte) (salt, bcHash, nonce, ct []byte, err error) {
	const minHdr = 4 + 1 + saltLen + 2
	if len(b) < minHdr {
		return nil, nil, nil, nil, ErrCorrupted
	}
	if string(b[:4]) != magic {
		return nil, nil, nil, nil, ErrCorrupted
	}
	if b[4] != version {
		return nil, nil, nil, nil, ErrVersion
	}
	salt = b[5 : 5+saltLen]
	off := 5 + saltLen
	bcLen := int(binary.BigEndian.Uint16(b[off:]))
	off += 2
	if bcLen == 0 || off+bcLen+nonceLen+16 > len(b) { // +16: GCM tag minimum
		return nil, nil, nil, nil, ErrCorrupted
	}
	bcHash = b[off : off+bcLen]
	off += bcLen
	nonce = b[off : off+nonceLen]
	off += nonceLen
	ct = b[off:]
	return salt, bcHash, nonce, ct, nil
}

// bcryptInput prehashes passphrases longer than bcrypt's 72-byte limit with
// SHA-512 (spec §4.9) so long passphrases are never silently truncated.
func bcryptInput(pw string) []byte {
	b := []byte(pw)
	if len(b) <= 72 {
		return b
	}
	sum := sha512.Sum512(b)
	return sum[:]
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// atomicWrite writes the vault via temp-file + rename with fsync on both the
// temp file and the containing directory (M-3): without a dir fsync a crash
// right after the rename can leave the vault zero-length or half-written on
// ext4 — every profile lost, permanently, with no backup slot.
func atomicWrite(path string, b []byte) error {
	return atomicfile.Write(path, b, 0o600)
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
