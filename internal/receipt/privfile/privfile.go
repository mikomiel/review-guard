// Package privfile stores small private JSON documents with fail-closed file
// checks, atomic replacement, and a per-document advisory lock.
//
// A document KEY is the file KEY.json; its lock is KEY.lock in the same
// directory. Only Prune removes a lock file, and only while it holds the
// exclusive lock. A process can still have the removed file open, so every lock
// counts only after a check that the name still refers to the locked file.
package privfile

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mikomiel/review-guard/internal/contract"
)

// Sentinel errors behind the contract refusals; test them with errors.Is.
var (
	// ErrBusy means that another live handle holds the lock.
	ErrBusy = errors.New("lock is held by another live handle")
	// ErrInvalid means that stored content exists but cannot be trusted.
	ErrInvalid = errors.New("stored document is invalid")
	// ErrConflict means that a handle or a requested change is stale or does
	// not fit the stored state.
	ErrConflict = errors.New("change conflicts with the stored state")
)

const (
	dirMode  fs.FileMode = 0o700
	fileMode fs.FileMode = 0o600

	lockRetryInterval = 5 * time.Millisecond
	openTries         = 10 // a file can be replaced or removed several times
	pruneBatch        = 256
)

// Key returns a file-name-safe digest of the length-delimited parts.
func Key(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		fmt.Fprintf(h, "%d:%s", len(p), p)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Decode strictly decodes data into v. Unknown, duplicate, and case-mismatched
// names, invalid UTF-8, and trailing data are refused.
func Decode(data []byte, v any) error {
	if err := json.Unmarshal(data, v,
		json.RejectUnknownMembers(true),
		json.MatchCaseInsensitiveNames(false),
		jsontext.AllowDuplicateNames(false),
		jsontext.AllowInvalidUTF8(false),
	); err != nil {
		return Invalid(fmt.Sprintf("decode stored document: %v", err))
	}
	return nil
}

// Invalid returns a HISTORY_UNREADABLE refusal that wraps ErrInvalid.
func Invalid(detail string) error {
	return contract.WrapRefusal(contract.RefusalHistoryUnreadable, detail, ErrInvalid)
}

// Conflict returns a LOCK_UNSAFE refusal that wraps ErrConflict.
func Conflict(detail string) error {
	return contract.WrapRefusal(contract.RefusalLockUnsafe, detail, ErrConflict)
}

func unsafeErr(detail string, err error) error {
	return contract.WrapRefusal(contract.RefusalLockUnsafe, detail, err)
}

// Doc is one document whose exclusive lock is held until Close.
type Doc struct {
	mu   sync.Mutex
	dir  *directory
	lock *lockFile
	key  string
	max  int
	last []byte // content last read or written; nil when absent
	// written is the time of the last write before Open.
	written time.Time
}

// Open creates dir when needed, takes the exclusive lock of key, and reads the
// document. It never blocks in the lock call; it retries a held lock until wait
// has passed and then fails with ErrBusy.
func Open(dir, key string, maxBytes int, wait time.Duration) (*Doc, error) {
	d, err := openDir(dir, true)
	if err != nil {
		return nil, err
	}
	doc := &Doc{dir: d, key: key, max: maxBytes}
	deadline := time.Now().Add(wait)
	for {
		doc.lock, err = d.lock(key+".lock", true)
		if !errors.Is(err, ErrBusy) || !time.Now().Before(deadline) {
			break
		}
		time.Sleep(lockRetryInterval)
	}
	if err == nil {
		doc.last, doc.written, err = d.read(key+".json", maxBytes)
	}
	if err != nil {
		doc.Close()
		return nil, err
	}
	return doc, nil
}

// Peek reads a document without creating any file. written is the time of its
// last write. held reports whether a live handle has the exclusive lock. data is
// nil when the document is absent.
func Peek(dir, key string, maxBytes int) (data []byte, written time.Time, held bool, err error) {
	d, err := openDir(dir, false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, time.Time{}, false, nil
	}
	if err != nil {
		return nil, time.Time{}, false, err
	}
	defer d.close()

	// A writer creates the lock before the document. When the lock was absent
	// but a document is present, a writer may have started in between, so the
	// second pass probes the lock again.
	for range 2 {
		lock, lockErr := d.lock(key+".lock", false)
		held = errors.Is(lockErr, ErrBusy)
		absent := errors.Is(lockErr, fs.ErrNotExist)
		if lockErr != nil && !held && !absent {
			return nil, time.Time{}, false, lockErr
		}
		// The shared lock stays held during the read, so that a free lock and
		// the content belong to the same moment.
		data, written, err = d.read(key+".json", maxBytes)
		if lock != nil {
			lock.release()
		}
		if err != nil || data == nil || !absent {
			break
		}
	}
	return data, written, held, err
}

// Data returns a copy of the current content, or nil when it is absent.
func (d *Doc) Data() []byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	return bytes.Clone(d.last)
}

// Written returns the time of the last write before Open, or the zero time when
// the document was absent.
func (d *Doc) Written() time.Time { return d.written }

// Write atomically replaces the document. It fails when the handle is closed,
// when its lock file or directory was replaced, or when the stored content is
// not the content that this handle last saw. On error the handle is closed: the
// caller must open it again to learn which content is durable.
func (d *Doc) Write(data []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.lock == nil {
		return Conflict("handle is closed")
	}
	if len(data) > d.max {
		return contract.NewRefusal(contract.RefusalArgumentInvalid,
			fmt.Sprintf("document is %d bytes, limit is %d", len(data), d.max))
	}
	err := d.verifyUnchanged()
	if err == nil {
		err = d.dir.write(d.key+".json", data)
	}
	if err != nil {
		d.closeLocked()
		return err
	}
	d.last = bytes.Clone(data)
	return nil
}

// verifyUnchanged proves that this handle still owns the document and that the
// stored content is what it last saw.
func (d *Doc) verifyUnchanged() error {
	if err := d.dir.verify(); err != nil {
		return errors.Join(Conflict("handle directory was replaced"), err)
	}
	if err := d.lock.verify(); err != nil {
		return errors.Join(Conflict("handle lock was replaced"), err)
	}
	cur, _, err := d.dir.read(d.key+".json", d.max)
	if err != nil {
		return err
	}
	if (cur == nil) != (d.last == nil) || !bytes.Equal(cur, d.last) {
		return Conflict("stored document changed under the handle")
	}
	return nil
}

// Prune removes every document in dir that was last written before cutoff,
// except when keep returns true for its content, and every lock file without a
// document that was created before cutoff. It skips a key that another handle
// has locked. A file that fails the safety checks stays; the first such error is
// returned and does not stop the others. Where locks of other processes are not
// visible, it does nothing.
func Prune(dir string, maxBytes int, cutoff time.Time, keep func(data []byte) bool) error {
	if !seesOtherLocks {
		return nil
	}
	d, err := openDir(dir, false)
	if err != nil {
		return err
	}
	defer d.close()
	f, err := d.root.Open(".")
	if err != nil {
		return unsafeErr("open state directory", err)
	}
	defer f.Close()
	var first error
	for {
		names, err := f.Readdirnames(pruneBatch)
		for _, name := range names {
			ext := filepath.Ext(name)
			key := strings.TrimSuffix(name, ext)
			if ext != ".json" && ext != ".lock" || len(key) != hex.EncodedLen(sha256.Size) {
				continue
			}
			if err := d.prune(key, maxBytes, cutoff, keep); first == nil {
				first = err
			}
		}
		if errors.Is(err, io.EOF) {
			return first
		}
		if err != nil {
			return errors.Join(first, unsafeErr("list state directory", err))
		}
	}
}

// prune applies the rule of Prune to one key.
func (d *directory) prune(key string, maxBytes int, cutoff time.Time, keep func(data []byte) bool) error {
	old := func() bool {
		info, err := d.root.Lstat(key + ".json")
		if errors.Is(err, fs.ErrNotExist) {
			info, err = d.root.Lstat(key + ".lock")
		}
		return err == nil && info.ModTime().Before(cutoff)
	}
	if !old() {
		return nil
	}
	lock, err := d.lock(key+".lock", true)
	if errors.Is(err, ErrBusy) {
		return nil
	}
	if err != nil {
		return err
	}
	defer lock.release()
	data, _, err := d.read(key+".json", maxBytes)
	if err != nil {
		return err
	}
	// Look at the time again, because it could change before the lock.
	if data != nil && (!old() || keep(data)) {
		return nil
	}
	// The lock goes last, so that a crash leaves no document without a lock.
	for _, ext := range []string{".json", ".tmp", ".lock"} {
		if err := d.root.Remove(key + ext); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return unsafeErr("remove old state file", err)
		}
	}
	return nil
}

// Close releases the lock. It is safe to call more than once.
func (d *Doc) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closeLocked()
}

func (d *Doc) closeLocked() {
	if d.lock != nil {
		d.lock.release()
		d.lock = nil
	}
	d.dir.close()
}

// directory is a verified private directory. Every access goes through root, so
// replacing the path after the check cannot redirect it.
type directory struct {
	path string
	root *os.Root
}

func openDir(path string, create bool) (*directory, error) {
	if !filepath.IsAbs(path) {
		return nil, unsafeErr("state directory path must be absolute", nil)
	}
	path = filepath.Clean(path)
	if create {
		if err := makeDir(path); err != nil {
			return nil, unsafeErr("create state directory", err)
		}
	}
	// Check the type before the open, because opening a FIFO blocks.
	info, err := os.Lstat(path)
	if err != nil {
		return nil, unsafeErr("inspect state directory", err)
	}
	if !info.IsDir() {
		return nil, unsafeErr("state directory must be a non-symlink directory", nil)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, unsafeErr("open state directory", err)
	}
	d := &directory{path: path, root: root}
	if err := d.verify(); err != nil {
		d.close()
		return nil, err
	}
	return d, nil
}

// makeDir creates path and its missing parents and makes each entry durable.
func makeDir(path string) error {
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	parent := filepath.Dir(path)
	if parent == path {
		return fs.ErrNotExist
	}
	if err := makeDir(parent); err != nil {
		return err
	}
	if err := os.Mkdir(path, dirMode); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	f, err := os.Open(parent)
	if err != nil {
		return err
	}
	return errors.Join(syncDir(f), f.Close())
}

// verify proves that path still names the open directory and that it is private.
func (d *directory) verify() error {
	named, err := os.Lstat(d.path)
	if err != nil {
		return unsafeErr("inspect state directory", err)
	}
	if !named.IsDir() {
		return unsafeErr("state directory must be a non-symlink directory", nil)
	}
	opened, err := d.root.Stat(".")
	if err != nil {
		return unsafeErr("inspect open state directory", err)
	}
	if !os.SameFile(named, opened) {
		return unsafeErr("state directory was replaced", nil)
	}
	return checkPrivate(named, dirMode)
}

func (d *directory) close() { _ = d.root.Close() }

// inspect checks the named file without following a symlink.
func (d *directory) inspect(name string) (fs.FileInfo, error) {
	info, err := d.root.Lstat(name)
	if err != nil {
		return nil, unsafeErr("inspect state file", err)
	}
	if !info.Mode().IsRegular() {
		return nil, unsafeErr("state file must be a regular non-symlink file", nil)
	}
	return info, checkPrivate(info, fileMode)
}

// open opens an existing private file and proves that the opened file is the
// inspected one. It repeats both steps when a writer replaced the file between
// them. An absent file keeps fs.ErrNotExist in the error chain.
func (d *directory) open(name string, flag int) (*os.File, error) {
	for range openTries {
		named, err := d.inspect(name)
		if err != nil {
			return nil, err
		}
		f, err := d.root.OpenFile(name, flag|openNoFollow, 0)
		if err != nil {
			return nil, unsafeErr("open state file", err)
		}
		opened, err := f.Stat()
		if err == nil && os.SameFile(named, opened) {
			return f, nil
		}
		_ = f.Close()
		if err != nil {
			return nil, unsafeErr("inspect open state file", err)
		}
	}
	return nil, unsafeErr("state file changed while it was opened", nil)
}

func (d *directory) read(name string, maxBytes int) ([]byte, time.Time, error) {
	f, err := d.open(name, os.O_RDONLY)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, time.Time{}, nil
	}
	if err != nil {
		return nil, time.Time{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, time.Time{}, unsafeErr("inspect open state file", err)
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)+1))
	if err != nil {
		return nil, time.Time{}, errors.Join(Invalid("read stored document"), err)
	}
	if len(data) > maxBytes {
		return nil, time.Time{}, Invalid(fmt.Sprintf("stored document exceeds %d bytes", maxBytes))
	}
	return data, info.ModTime(), nil
}

// write runs only under the exclusive lock, so the temporary name is fixed and
// a file that a crash left behind is replaced instead of collected. See tryLock
// for the limits of that lock on !unix platforms.
func (d *directory) write(name string, data []byte) error {
	tmp := strings.TrimSuffix(name, ".json") + ".tmp"
	if err := d.root.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return unsafeErr("remove stale temporary file", err)
	}
	f, err := d.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|openNoFollow, fileMode)
	if err != nil {
		return unsafeErr("create temporary file", err)
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err == nil {
		err = d.root.Rename(tmp, name)
	}
	if err != nil {
		_ = d.root.Remove(tmp)
		return unsafeErr("replace stored document", err)
	}
	dir, err := d.root.Open(".")
	if err != nil {
		return unsafeErr("open state directory for sync", err)
	}
	if err := errors.Join(syncDir(dir), dir.Close()); err != nil {
		return unsafeErr("sync state directory", err)
	}
	return nil
}

type lockFile struct {
	dir    *directory
	name   string
	file   *os.File
	unlock func()
}

// lock takes an exclusive lock and creates the lock file, or takes a shared
// lock on an existing file. It starts again when the file was removed before it
// was locked, because a lock on a removed file excludes nobody.
func (d *directory) lock(name string, exclusive bool) (*lockFile, error) {
	flag := os.O_RDONLY
	if exclusive {
		flag = os.O_RDWR
	}
	for range openTries {
		if exclusive {
			f, err := d.root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL|openNoFollow, fileMode)
			if err == nil {
				err = f.Close()
			}
			if err != nil && !errors.Is(err, fs.ErrExist) {
				return nil, unsafeErr("create lock file", err)
			}
		}
		f, err := d.open(name, flag)
		if exclusive && errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		unlock, err := tryLock(f, filepath.Join(d.path, name), exclusive)
		if err != nil {
			_ = f.Close()
			return nil, unsafeErr("lock state file", err)
		}
		l := &lockFile{dir: d, name: name, file: f, unlock: unlock}
		if err = l.verify(); err == nil {
			return l, nil
		}
		l.release()
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	return nil, unsafeErr("lock file is replaced all the time", ErrBusy)
}

// verify proves that the lock name still refers to the locked file. When that
// file has lost its name, the error wraps fs.ErrNotExist.
func (l *lockFile) verify() error {
	named, err := l.dir.inspect(l.name)
	if err != nil {
		return err
	}
	held, err := l.file.Stat()
	if err != nil {
		return unsafeErr("inspect held lock file", err)
	}
	if !os.SameFile(named, held) {
		return unsafeErr("lock file was replaced", fs.ErrNotExist)
	}
	return nil
}

func (l *lockFile) release() {
	l.unlock()
	_ = l.file.Close()
}
