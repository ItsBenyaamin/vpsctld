package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"golang.org/x/crypto/bcrypt"

	"vpscontroller/internal/auth"
)

const (
	magic     = "VPSV"
	version   = 1
	bcryptCst = 12
	saltLen   = 16
	nonceLen  = 12
)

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
	mu        sync.Mutex
	path      string
	key       []byte // 32B Argon2id key (zeroed on Close)
	gcm       cipher.AEAD
	salt      []byte
	nonceSalt []byte // 4B per-file random, never rotates
	bcHash    []byte
	counter   uint64
	data      Data
	closed    bool
}

// Create makes a new vault at path (fails ErrExists if present) and returns
// it locked. bcrypt cost 12; file written 0600 (spec §6.1).
func Create(path, password string) (*Store, error) {
	if _, err := os.Stat(path); err == nil {
		return nil, ErrExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := acquireLock(path); err != nil {
		return nil, err
	}
	s := &Store{
		path: path,
		data: Data{Profiles: []Profile{}, Sessions: []SessionRec{}},
	}
	var err error
	ok := false
	// Any failure after acquiring the lock must release it (and zero the key).
	defer func() {
		if !ok {
			zero(s.key)
			_ = releaseLock(path)
		}
	}()
	s.salt = make([]byte, saltLen)
	s.nonceSalt = make([]byte, 4)
	if _, err = rand.Read(s.salt); err != nil {
		return nil, err
	}
	if _, err = rand.Read(s.nonceSalt); err != nil {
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
	if err := acquireLock(path); err != nil {
		return nil, err
	}
	locked := true
	defer func() {
		if locked {
			_ = releaseLock(path)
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
		path:      path,
		salt:      salt,
		bcHash:    bcHash,
		key:       key,
		gcm:       gcm,
		nonceSalt: append([]byte(nil), nonce[:4]...),
		counter:   binary.BigEndian.Uint64(nonce[4:]),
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
	if newPass == "" {
		return errors.New("empty password")
	}
	salt := make([]byte, saltLen)
	nonceSalt := make([]byte, 4)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	if _, err := rand.Read(nonceSalt); err != nil {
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
	s.salt, s.bcHash, s.nonceSalt, s.key, s.gcm = salt, bcHash, nonceSalt, key, gcm
	return s.writeLocked()
}

// Save atomically rewrites the vault (temp file + rename, no .tmp left
// behind). The GCM nonce is per-file random salt ‖ ever-incrementing counter
// (spec §4.9) — never reused, no birthday risk on unbounded saves.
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
	_ = releaseLock(s.path)
}

// writeLocked seals the body and replaces the file. Caller holds s.mu (or
// owns the store exclusively, as in Create).
func (s *Store) writeLocked() error {
	pt, err := json.Marshal(&s.data)
	if err != nil {
		return err
	}
	s.counter++
	nonce := make([]byte, nonceLen)
	copy(nonce, s.nonceSalt)
	binary.BigEndian.PutUint64(nonce[4:], s.counter)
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
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("cannot enforce 0600: %w", err)
	}
	if err := syncTempFile(tmp); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(filepath.Dir(path))
}

// syncTempFile fsyncs an already-closed file's contents.
func syncTempFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// syncDir fsyncs a directory so a completed rename's dirent is durable.
// No-op on Windows: FlushFileBuffers on a directory handle fails with
// ERROR_ACCESS_DENIED there, which would fail every vault save (review #3).
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
