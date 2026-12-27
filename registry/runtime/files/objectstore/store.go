package objectstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/files"
	"github.com/910-software-solutions/stego/registry/runtime/httpclient"
)

// Config names one bucket and how the service reaches it.
type Config = files.OutsideConfig

// Store is one bucket. It is a files.Outside.
type Store struct {
	name, region, credentialFile string
	host, base                   string
	client                       *httpclient.Client
	now                          func() time.Time
	// silence is the longest time in which a read of an object gets no byte.
	silence time.Duration
}

var _ files.Outside = (*Store)(nil)

var (
	namePattern   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	notName       = regexp.MustCompile(`[^a-z0-9]+`)
	regionPattern = regexp.MustCompile(`^[a-z0-9-]{1,63}$`)
	// objectPattern is the form of each object name of the file runtime, so a name needs no escape in a path.
	objectPattern = regexp.MustCompile(`^[a-z0-9]+(?:[/-][a-z0-9]+)*$`)
	// credentialPattern takes no space, control character or second colon, and no slash in the ID, which the signature uses.
	credentialPattern = regexp.MustCompile(`^([!-.0-9;-~]{1,128}):([!-9;-~]{1,256})$`)
	basePattern       = regexp.MustCompile(`^(?:/[A-Za-z0-9._-]+)?$`)
)

// requestTime is the time limit of a request with no large body, and transferRate the slowest rate of a large one, in
// bytes for each second, on top of it.
const (
	requestTime = 30 * time.Second
	// maxSilence is the longest wait for the first byte of an object and for each next one, and for the mark. People wait
	// for these reads, and each one holds a place, so a bucket that takes a connection and gives no answer is soon told.
	maxSilence   = 10 * time.Second
	transferRate = 256 << 10
)

// maxAnswer is the most bytes of an answer that is not an object: one page of a list.
const maxAnswer = 4 << 20

// nameOf gives the name of the store at the URL of a bucket, for a deployment that states none: the name of the bucket
// and a short hash of the whole address. It is a label for the settings, the log and the health signals: the record of a
// file names its store by the permanent ID in the mark of the bucket (ST-SUP-RP31-LC02).
func nameOf(address string) string {
	u, err := url.Parse(strings.TrimSuffix(address, "/"))
	if err != nil || u.Host == "" {
		return ""
	}
	bucket := strings.TrimPrefix(u.EscapedPath(), "/")
	if bucket == "" {
		bucket, _, _ = strings.Cut(u.Host, ".")
	}
	bucket = strings.Trim(notName.ReplaceAllString(strings.ToLower(bucket), "-"), "-")
	sum := sha256.Sum256([]byte(strings.ToLower(u.Host) + u.EscapedPath()))
	return "b-" + bucket[:min(len(bucket), 48)] + "-" + hex.EncodeToString(sum[:4])
}

// Open makes the client of one bucket as the store that the file runtime takes.
func Open(c Config) (files.Outside, error) {
	s, err := New(c)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// New makes the client of one bucket. It sends no request.
func New(c Config) (*Store, error) {
	if c.Name == "" {
		c.Name = nameOf(c.URL)
	}
	if !namePattern.MatchString(c.Name) || c.Name == files.InDatabase {
		return nil, errors.New("objectstore: the name of the store must be 1 to 63 lower-case letters, digits and hyphens, and not " + files.InDatabase)
	}
	if !regionPattern.MatchString(c.Region) {
		return nil, errors.New("objectstore: the region must be 1 to 63 lower-case letters, digits and hyphens")
	}
	address, err := url.Parse(strings.TrimSuffix(c.URL, "/"))
	if err != nil || address.Scheme != "https" || address.Host == "" || !basePattern.MatchString(address.EscapedPath()) {
		return nil, errors.New("objectstore: the address must be the HTTPS URL of the bucket, with the bucket in the host name or as its one path segment")
	}
	s := &Store{name: c.Name, region: c.Region, credentialFile: c.CredentialFile, host: address.Host, base: address.EscapedPath(), now: time.Now, silence: maxSilence}
	if _, err := s.credential(); err != nil {
		return nil, err
	}
	s.client, err = httpclient.New(httpclient.Options{BaseURL: address.String(), CAFile: c.CAFile, Timeout: 30 * time.Second, StreamLimit: httpclient.MaxStreamLimit})
	if err != nil {
		return nil, fmt.Errorf("objectstore: %w", err)
	}
	return s, nil
}

// Close ends each open request and closes the connections.
func (s *Store) Close() { s.client.Close() }

// Name gives the name of the store in the settings and in the health signals.
func (s *Store) Name() string { return s.name }

func (s *Store) credential() (credential, error) {
	text, err := httpclient.ReadPrivateFile(s.credentialFile)
	if err != nil {
		return credential{}, errors.New("objectstore: the credential file does not read: it must be a private file of at most 16 KiB")
	}
	parts := credentialPattern.FindStringSubmatch(strings.TrimRight(string(text), "\r\n"))
	if parts == nil {
		return credential{}, errors.New("objectstore: the credential file must hold one line, <access key ID>:<secret access key>")
	}
	return credential{id: parts[1], secret: parts[2]}, nil
}

// Error is an answer of the store that refuses a request: its status and its code, such as AccessDenied. It holds no
// name of an object and no other text of the store.
type Error struct {
	Status int
	Code   string
}

func (e *Error) Error() string {
	return fmt.Sprintf("objectstore: the store refused the request with the status %d and the code %s", e.Status, e.Code)
}

// Is makes a missing object match files.ErrNoObject, and a condition of a write that does not hold match
// files.ErrChanged.
func (e *Error) Is(target error) bool {
	switch target {
	case files.ErrNoObject:
		return e.Status == http.StatusNotFound && e.Code != "NoSuchBucket"
	case files.ErrChanged:
		return e.Status == http.StatusPreconditionFailed || e.Status == http.StatusConflict
	}
	return false
}

// request is one request to the bucket.
type request struct {
	method, object string
	query          url.Values
	header         http.Header
	// data is a small body, which the signature covers; body is a stream of size bytes, which it does not.
	data []byte
	body io.Reader
	size int64
	// limit is the time limit; zero is requestTime.
	limit time.Duration
}

// send signs and sends r, and gives the answer of a status below 300. Each other status is an *Error.
func (s *Store) send(ctx context.Context, r request) (*httpclient.Incoming, error) {
	key, err := s.credential()
	if err != nil {
		return nil, err
	}
	path := "/"
	if r.object != "" {
		if !objectPattern.MatchString(r.object) {
			return nil, errors.New("objectstore: the name of an object has another form")
		}
		path += r.object
	}
	header := r.header.Clone()
	if header == nil {
		header = http.Header{}
	}
	hash := unsignedPayload
	if r.body == nil {
		sum := sha256.Sum256(r.data)
		hash = hex.EncodeToString(sum[:])
		if r.size = int64(len(r.data)); r.size > 0 {
			r.body = bytes.NewReader(r.data)
		}
	}
	key.sign(header, r.method, s.host, s.base+path, r.query, hash, s.region, s.now())
	if len(r.query) > 0 {
		path += "?" + encodeQuery(r.query)
	}
	if r.limit == 0 {
		r.limit = requestTime
	}
	answer, err := s.client.Transfer(ctx, httpclient.Transfer{Method: r.method, Path: path, Header: header, Body: r.body, Size: r.size, Limit: r.limit})
	if errors.Is(err, httpclient.ErrRedirect) {
		return nil, fmt.Errorf("objectstore: the store redirects the request: the address or the region of the bucket is wrong: %w", err)
	}
	if err != nil {
		return nil, fmt.Errorf("objectstore: %w", err)
	}
	if answer.StatusCode < 300 {
		return answer, nil
	}
	defer answer.Body.Close()
	refused := &Error{Status: answer.StatusCode, Code: "unknown"}
	var text struct {
		Code string `xml:"Code"`
	}
	if data, err := io.ReadAll(io.LimitReader(answer.Body, 64<<10)); err == nil && xml.Unmarshal(data, &text) == nil && codePattern.MatchString(text.Code) {
		refused.Code = text.Code
	}
	return nil, refused
}

var codePattern = regexp.MustCompile(`^[A-Za-z0-9.]{1,64}$`)

// done sends r and reads its answer to the end, of at most maxAnswer bytes.
func (s *Store) done(ctx context.Context, r request) ([]byte, http.Header, error) {
	answer, err := s.send(ctx, r)
	if err != nil {
		return nil, nil, err
	}
	defer answer.Body.Close()
	data, err := io.ReadAll(io.LimitReader(answer.Body, maxAnswer+1))
	if err != nil {
		return nil, nil, fmt.Errorf("objectstore: %w", err)
	}
	if len(data) > maxAnswer {
		return nil, nil, errors.New("objectstore: the answer is larger than its limit")
	}
	return data, answer.Header, nil
}

// transferLimit is the time limit of a transfer of size bytes.
func transferLimit(size int64) time.Duration {
	return min(requestTime+time.Duration(size/transferRate)*time.Second, httpclient.MaxTransferTime)
}

// Put writes the object name of exactly size bytes from body. The object is there whole or not at all.
func (s *Store) Put(ctx context.Context, name string, size int64, body io.Reader) error {
	if size <= 0 {
		return errors.New("objectstore: an object holds at least one byte")
	}
	_, _, err := s.done(ctx, request{method: http.MethodPut, object: name, header: http.Header{"Content-Type": {"application/octet-stream"}}, body: body, size: size, limit: transferLimit(size)})
	return err
}

// errSilent is the error of a read of an object when the store gives no byte for maxSilence.
var errSilent = errors.New("objectstore: the store gives no answer")

// watched is the body of an object. Each read of it ends when the store gives no byte in time; the time that the caller
// takes between two reads does not count.
type watched struct {
	io.ReadCloser
	ctx     context.Context
	cancel  context.CancelCauseFunc
	timer   *time.Timer
	silence time.Duration
}

func (w *watched) Read(p []byte) (int, error) {
	w.timer.Reset(w.silence)
	n, err := w.ReadCloser.Read(p)
	w.timer.Stop()
	if err != nil && err != io.EOF && context.Cause(w.ctx) == errSilent {
		err = errSilent
	}
	return n, err
}

func (w *watched) Close() error {
	w.timer.Stop()
	defer w.cancel(nil)
	return w.ReadCloser.Close()
}

// Get gives the bytes of the object name from offset to its end, of an object of size bytes. The caller closes it. It
// fails with files.ErrNoObject for an object that is not there, and when the store gives no byte for maxSilence.
func (s *Store) Get(ctx context.Context, name string, offset, size int64) (io.ReadCloser, error) {
	if offset < 0 || offset >= size {
		return nil, errors.New("objectstore: the offset is not in the object")
	}
	r := request{method: http.MethodGet, object: name, limit: transferLimit(size - offset)}
	if offset > 0 {
		r.header = http.Header{"Range": {fmt.Sprintf("bytes=%d-", offset)}}
	}
	ctx, cancel := context.WithCancelCause(ctx)
	timer := time.AfterFunc(s.silence, func() { cancel(errSilent) })
	answer, err := s.send(ctx, r)
	timer.Stop()
	if err != nil {
		defer cancel(nil)
		if context.Cause(ctx) == errSilent {
			return nil, errSilent
		}
		return nil, err
	}
	body := &watched{answer.Body, ctx, cancel, timer, s.silence}
	// A store that knows no range answers with the whole object, which must not be read as the part.
	if want := fmt.Sprintf("bytes %d-%d/%d", offset, size-1, size); answer.Length != size-offset ||
		offset > 0 && (answer.StatusCode != http.StatusPartialContent || answer.Header.Get("Content-Range") != want) ||
		offset == 0 && answer.StatusCode != http.StatusOK {
		body.Close()
		return nil, files.ErrObject
	}
	return body, nil
}

// Remove removes the object name. An object that is not there is no error.
func (s *Store) Remove(ctx context.Context, name string) error {
	_, _, err := s.done(ctx, request{method: http.MethodDelete, object: name})
	if errors.Is(err, files.ErrNoObject) {
		return nil
	}
	return err
}

// List gives one page of the objects whose names begin with prefix, in the order of their names, from the first name
// after after, and whether there are more.
func (s *Store) List(ctx context.Context, prefix, after string) ([]files.Listed, bool, error) {
	query := url.Values{"list-type": {"2"}, "prefix": {prefix}, "max-keys": {"1000"}}
	if after != "" {
		query.Set("start-after", after)
	}
	data, _, err := s.done(ctx, request{method: http.MethodGet, query: query})
	if err != nil {
		return nil, false, err
	}
	var page struct {
		XMLName     xml.Name `xml:"ListBucketResult"`
		IsTruncated bool     `xml:"IsTruncated"`
		Contents    []struct {
			Key          string    `xml:"Key"`
			LastModified time.Time `xml:"LastModified"`
		} `xml:"Contents"`
	}
	if err := xml.Unmarshal(data, &page); err != nil {
		return nil, false, errors.New("objectstore: the list of the objects does not read")
	}
	out := make([]files.Listed, 0, len(page.Contents))
	last := after
	for _, c := range page.Contents {
		// A page out of its order would let the cleaning pass over an object, or go round with no end.
		if c.Key <= last || !strings.HasPrefix(c.Key, prefix) || c.LastModified.IsZero() {
			return nil, false, errors.New("objectstore: the list of the objects is not in the order of their names")
		}
		last = c.Key
		out = append(out, files.Listed{Name: c.Key, Changed: c.LastModified})
	}
	if page.IsTruncated && len(out) == 0 {
		return nil, false, errors.New("objectstore: the list of the objects has a page with no object before its end")
	}
	return out, page.IsTruncated, nil
}

// maxMark is the most bytes of a small object of ReadMark and WriteMark.
const maxMark = 4 << 10

// ReadMark gives the small object name and its version tag, for WriteMark. It fails with files.ErrNoObject when it is
// not there.
func (s *Store) ReadMark(ctx context.Context, name string) ([]byte, string, error) {
	data, header, err := s.done(ctx, request{method: http.MethodGet, object: name, limit: s.silence})
	if err != nil {
		return nil, "", err
	}
	tag := header.Get("Etag")
	if len(data) > maxMark || tag == "" {
		return nil, "", errors.New("objectstore: the mark of the bucket has another form")
	}
	return data, tag, nil
}

// WriteMark writes the small object name over the version tag of ReadMark, or a new object when tag is empty. It fails
// with files.ErrChanged when the object in the store is another one.
func (s *Store) WriteMark(ctx context.Context, name string, data []byte, tag string) error {
	if len(data) == 0 || len(data) > maxMark {
		return errors.New("objectstore: the mark of the bucket has another size")
	}
	header := http.Header{"Content-Type": {"application/json"}}
	if tag == "" {
		header.Set("If-None-Match", "*")
	} else {
		header.Set("If-Match", tag)
	}
	_, _, err := s.done(ctx, request{method: http.MethodPut, object: name, header: header, data: data})
	if tag != "" && errors.Is(err, files.ErrNoObject) {
		return files.ErrChanged
	}
	return err
}

// The form of the settings of a bucket, as far as Check reads them.
type (
	versioning struct {
		XMLName xml.Name `xml:"VersioningConfiguration"`
		Status  string   `xml:"Status"`
	}
	objectLock struct {
		XMLName xml.Name `xml:"ObjectLockConfiguration"`
		Enabled string   `xml:"ObjectLockEnabled"`
		Rule    *struct {
			Default *struct {
				Mode string `xml:"Mode"`
			} `xml:"DefaultRetention"`
		} `xml:"Rule"`
	}
	lifecycle struct {
		XMLName xml.Name        `xml:"LifecycleConfiguration"`
		Rules   []lifecycleRule `xml:"Rule"`
	}
	lifecycleRule struct {
		Status string  `xml:"Status"`
		Prefix *string `xml:"Prefix"`
		Filter *struct {
			Prefix *string   `xml:"Prefix"`
			Other  []anyRule `xml:",any"`
		} `xml:"Filter"`
		Expiration *struct {
			Days string `xml:"Days"`
			Date string `xml:"Date"`
		} `xml:"Expiration"`
		Noncurrent *struct {
			Days  string `xml:"NoncurrentDays"`
			Newer string `xml:"NewerNoncurrentVersions"`
		} `xml:"NoncurrentVersionExpiration"`
	}
	anyRule struct{ XMLName xml.Name }
)

// reach gives the prefix of the names that a rule is for, and whether another condition makes it for a part of them.
func (r lifecycleRule) reach() (string, bool) {
	prefix, part := "", false
	if r.Prefix != nil {
		prefix = *r.Prefix
	}
	if r.Filter != nil {
		if r.Filter.Prefix != nil {
			prefix = *r.Filter.Prefix
		}
		part = len(r.Filter.Other) > 0
	}
	return prefix, part
}

// Check reads the settings of the bucket and gives a *files.UnsafeError for a bucket that must not hold a file
// (ST-SUP-RP31-LC03): one with object lock, and one that keeps old versions with no rule that ends them, because both
// keep the bytes of a deleted file; and one with a rule that ends the objects themselves, because it would remove a
// file that is there. Each other error tells that the settings are not known, such as while the store is down.
func (s *Store) Check(ctx context.Context) (files.BucketState, error) {
	state := files.BucketState{}
	unsafe := func(reason string) (files.BucketState, error) {
		return files.BucketState{}, &files.UnsafeError{Store: s.name, Reason: reason}
	}
	var lock objectLock
	if known, err := s.setting(ctx, "object-lock", &lock); err != nil {
		return state, err
	} else if known && (lock.Enabled != "" || lock.Rule != nil) {
		return unsafe("it has object lock, which can keep the bytes of a deleted file")
	}
	var rules lifecycle
	if _, err := s.setting(ctx, "lifecycle", &rules); err != nil {
		return state, err
	}
	ends := 0
	for _, r := range rules.Rules {
		if r.Status != "Enabled" {
			continue
		}
		prefix, part := r.reach()
		if r.Expiration != nil && (r.Expiration.Days != "" || r.Expiration.Date != "") &&
			(strings.HasPrefix(files.ObjectPrefix, prefix) || strings.HasPrefix(prefix, files.ObjectPrefix) || strings.HasPrefix(files.MarkName, prefix)) {
			return unsafe("a lifecycle rule ends its objects, so it would remove files that are there")
		}
		if r.Noncurrent != nil && !part && r.Noncurrent.Newer == "" && strings.HasPrefix(files.ObjectPrefix, prefix) {
			if days, err := strconv.Atoi(r.Noncurrent.Days); err == nil && days > 0 && (ends == 0 || days < ends) {
				ends = days
			}
		}
	}
	var versions versioning
	if _, err := s.setting(ctx, "versioning", &versions); err != nil {
		return state, err
	}
	// Suspended stops new versions and keeps the old ones.
	if state.Versions = versions.Status != ""; state.Versions && ends == 0 {
		return unsafe("it keeps old versions and has no lifecycle rule that ends each of them after a number of days, so the bytes of a deleted file stay")
	}
	state.OldVersionDays = ends
	return state, nil
}

// setting reads one setting of the bucket into out. It gives false for a setting that the bucket or the store does not
// have.
func (s *Store) setting(ctx context.Context, name string, out any) (bool, error) {
	data, _, err := s.done(ctx, request{method: http.MethodGet, query: url.Values{name: {""}}})
	var refused *Error
	if errors.As(err, &refused) && (refused.Status == http.StatusNotFound && refused.Code != "NoSuchBucket" && refused.Code != "unknown" || refused.Status == http.StatusNotImplemented) {
		return false, nil
	}
	if errors.As(err, &refused) && refused.Status == http.StatusForbidden {
		return false, fmt.Errorf("objectstore: the access key may not read the setting %s of the bucket, which the start check needs: %w", name, err)
	}
	if err != nil {
		return false, err
	}
	if err := xml.Unmarshal(data, out); err != nil {
		return false, fmt.Errorf("objectstore: the setting %s of the bucket does not read", name)
	}
	return true, nil
}
