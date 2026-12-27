package fill

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// The kinds of key that may sign a fill's evidence.
const (
	KeySSH = "ssh"
	KeyGPG = "gpg"
)

// SSHNamespace is the namespace of an SSH signature of fill evidence, so a
// signature made for another purpose, such as a commit, does not count.
const SSHNamespace = "stego-fill"

// SignersFile is the file at the project root that lists the keys whose
// signatures may qualify a fill (ST-EXT-TM04).
const SignersFile = "SIGNERS"

// Signature is a person's signature of one fill's evidence (ST-VO44): the
// kind of key, the identity that SIGNERS lists for the key, and the armored
// signature over the evidence digest.
type Signature struct {
	KeyType string `yaml:"key_type"`
	Signer  string `yaml:"signer"`
	Armored string `yaml:"signature"`
}

// armorLines are the first and the last line of the armored signature of
// each key type, as ssh-keygen -Y sign and gpg --detach-sign --armor write it.
var armorLines = map[string][2]string{
	KeySSH: {"-----BEGIN SSH SIGNATURE-----", "-----END SSH SIGNATURE-----"},
	KeyGPG: {"-----BEGIN PGP SIGNATURE-----", "-----END PGP SIGNATURE-----"},
}

// check refuses a signature whose key type is not ssh or gpg, or whose
// signature is not one whole armored detached signature of that key type
// (ST-VO44-C01). The fault names the field.
func (s Signature) check() error {
	lines, ok := armorLines[s.KeyType]
	if !ok {
		return fmt.Errorf("signature.key_type %q is not %s or %s", s.KeyType, KeySSH, KeyGPG)
	}
	text := strings.Split(strings.TrimSpace(strings.ReplaceAll(s.Armored, "\r\n", "\n")), "\n")
	if len(text) < 3 || strings.TrimSpace(text[0]) != lines[0] || strings.TrimSpace(text[len(text)-1]) != lines[1] {
		return fmt.Errorf("signature.signature is not an armored detached %s signature from %s to %s", s.KeyType, lines[0], lines[1])
	}
	for _, line := range text[1 : len(text)-1] {
		if strings.HasPrefix(strings.TrimSpace(line), "-----") {
			return fmt.Errorf("signature.signature holds more than one armored block")
		}
	}
	return nil
}

// The reasons that VerifySignOff refuses a sign-off.
var (
	ErrOtherEvidence = errors.New("the sign-off signs other evidence")
	ErrNotCovered    = errors.New("the signature does not cover the evidence")
	ErrUnlistedKey   = errors.New("SIGNERS does not list the key")
	// ErrKeyNotValid is a GPG signature that verifies with a key of SIGNERS that is revoked or expired, or that
	// has expired itself, as gpgv reports it (security review of PR #475, I1).
	ErrKeyNotValid = errors.New("the key that made the signature is revoked or expired")
)

// VerifierError is a program that STEGO runs to verify a signature and that gave no verdict: it is missing, it cannot
// run, or it failed for a cause of its own. It is a refusal, as each other error of VerifySignOff: a signature that no
// program verified never qualifies a fill. It says nothing about the key or SIGNERS.
type VerifierError struct {
	// Program is the name of the program, such as ssh-keygen.
	Program string
	// Cause says in a sentence what is wrong with the program.
	Cause string
	// Fix says what to do.
	Fix string
}

func (e *VerifierError) Error() string { return e.Cause + "; " + e.Fix }

// verifierProgram is a program that verifies a signature.
type verifierProgram struct {
	// name is the name of the program, and verifies says what it verifies.
	name, verifies string
	// release is the release of the package that holds the program, as a person installs it.
	release string
}

// The programs that verify a signature. The operation find-principals of ssh-keygen, which verifySSH runs, is in each
// release from OpenSSH 8.2.
var (
	sshKeygen = verifierProgram{name: "ssh-keygen", verifies: "an SSH signature", release: "OpenSSH 8.2 or later"}
	gpgv      = verifierProgram{name: "gpgv", verifies: "a GPG signature", release: "a current release of GnuPG"}
)

// The last line that ssh-keygen writes on standard error when it gave its verdict: find-principals found no key of
// the allowed signers for the signature, and verify did not verify it.
const (
	noPrincipalLine = "No principal matched."
	notVerifiedLine = "Could not verify signature."
)

// noVerdict gives the VerifierError of a run of the program that ended with err and wrote output, or of one that
// ended well with no result, for a nil err.
func (p verifierProgram) noVerdict(err error, output string) *VerifierError {
	fault := &VerifierError{Program: p.name}
	program := fmt.Sprintf("the program %s, which verifies %s, ", p.name, p.verifies)
	var exit *exec.ExitError
	switch {
	case errors.Is(err, exec.ErrNotFound):
		fault.Cause = program + "is not installed, or no folder of the PATH holds it as an executable file"
		fault.Fix = fmt.Sprintf("install %s, which holds %s, and put it on the PATH", p.release, p.name)
	case err != nil && !errors.As(err, &exit):
		fault.Cause = fmt.Sprintf("%scannot run: %v", program, err)
		fault.Fix = fmt.Sprintf("repair the %s that is first on the PATH, or install %s", p.name, p.release)
	default:
		result := "ended with no result"
		if err != nil {
			result = "failed with " + err.Error()
		}
		if text := strings.Join(strings.Fields(output), " "); text != "" {
			if runes := []rune(text); len(runes) > maxVerifierOutput {
				text = string(runes[:maxVerifierOutput]) + "..."
			}
			result += fmt.Sprintf(" and wrote %q", text)
		}
		fault.Cause = program + result
		fault.Fix = fmt.Sprintf("see that the %s that is first on the PATH is of %s and can run here; when it is, the signature in fill.yaml is damaged, so sign the fill again with stego fill sign", p.name, p.release)
	}
	return fault
}

// maxVerifierOutput bounds the text of a program that a VerifierError quotes.
const maxVerifierOutput = 400

// verdict tells whether a run of ssh-keygen that ended with err ended with a verdict against the signature: the
// program ran to its end, and the last line of its standard error is line. Each line before it that other does not
// take makes it a failure of another cause, whose text the caller gives to the person.
func verdict(err error, stderr, line string, other func(string) bool) bool {
	var exit *exec.ExitError
	if !errors.As(err, &exit) || !exit.Exited() {
		return false
	}
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(stderr, "\r\n", "\n")), "\n")
	if lines[len(lines)-1] != line {
		return false
	}
	for _, text := range lines[:len(lines)-1] {
		if !other(text) {
			return false
		}
	}
	return true
}

// Signers is the SIGNERS file as STEGO reads it. Each SSH key is a line in
// the SSH allowed signers format. Each GPG key is a line that holds the
// identity and the word gpg, followed by the key's armored public key block.
// Comment lines start with #.
type Signers struct {
	sshLines []string
	openPGP  []openPGPSigner
}

// openPGPSigner is one GPG key that SIGNERS lists.
type openPGPSigner struct {
	principal   string
	key         []byte
	fingerprint string
}

// ParseSigners reads the content of a SIGNERS file.
func ParseSigners(data []byte) (Signers, error) {
	var signers Signers
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	line := 0
	for scanner.Scan() {
		line++
		text := strings.TrimSpace(scanner.Text())
		fields := strings.Fields(text)
		if len(fields) != 2 || fields[1] != KeyGPG {
			signers.sshLines = append(signers.sshLines, scanner.Text())
			continue
		}
		start := line
		var block []string
		for scanner.Scan() {
			line++
			block = append(block, scanner.Text())
			if strings.TrimSpace(scanner.Text()) == "-----END PGP PUBLIC KEY BLOCK-----" {
				break
			}
		}
		key, err := dearmor(block)
		if err != nil {
			return Signers{}, fmt.Errorf("SIGNERS line %d: the GPG key of %s: %w", start, fields[0], err)
		}
		fingerprint, err := primaryFingerprint(key)
		if err != nil {
			return Signers{}, fmt.Errorf("SIGNERS line %d: the GPG key of %s: %w", start, fields[0], err)
		}
		signers.openPGP = append(signers.openPGP, openPGPSigner{principal: fields[0], key: key, fingerprint: fingerprint})
	}
	if err := scanner.Err(); err != nil {
		return Signers{}, err
	}
	return signers, nil
}

// ReadSigners reads the SIGNERS file at the project root. A project with no
// SIGNERS file lists no key.
func ReadSigners(projectDir string) (Signers, error) {
	data, err := os.ReadFile(filepath.Join(projectDir, SignersFile))
	if errors.Is(err, os.ErrNotExist) {
		return Signers{}, nil
	}
	if err != nil {
		return Signers{}, err
	}
	return ParseSigners(data)
}

// VerifySignOff verifies a sign-off (ST-EXT-DS02). It accepts the sign-off
// only when it names the digest of the fill's current evidence and its
// signature verifies over exactly that digest, by the verification of SSH or
// GPG itself, by a key that SIGNERS lists. It gives the identity that SIGNERS
// lists for the key. A refusal wraps ErrOtherEvidence, ErrNotCovered,
// ErrUnlistedKey or ErrKeyNotValid, or is a VerifierError when the program that
// verifies gave no verdict.
func VerifySignOff(signOff *FillSignOff, evidenceDigest string, signers Signers) (string, error) {
	if signOff == nil {
		return "", errors.New("the fill has no sign-off")
	}
	if signOff.EvidenceDigest != evidenceDigest {
		return "", ErrOtherEvidence
	}
	switch signOff.Signature.KeyType {
	case KeySSH:
		return verifySSH(signOff.Signature.Armored, evidenceDigest, signers)
	case KeyGPG:
		return verifyOpenPGP(signOff.Signature.Armored, evidenceDigest, signers)
	default:
		return "", fmt.Errorf("%w: the key type %q is not %s or %s", ErrNotCovered, signOff.Signature.KeyType, KeySSH, KeyGPG)
	}
}

// verifySSH verifies an SSH signature with ssh-keygen -Y, against the SSH
// keys of SIGNERS, which ssh-keygen reads in the allowed signers format with
// its options. Only a run of ssh-keygen that verifies the signature accepts
// it. ErrUnlistedKey and ErrNotCovered are verdicts of ssh-keygen; a run with
// no verdict, such as of a missing program, is a VerifierError.
func verifySSH(signature, digest string, signers Signers) (string, error) {
	dir, err := os.MkdirTemp("", "stego-verify-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	allowed := filepath.Join(dir, "allowed_signers")
	signatureFile := filepath.Join(dir, "signature")
	if err := os.WriteFile(allowed, []byte(strings.Join(signers.sshLines, "\n")+"\n"), 0600); err != nil {
		return "", err
	}
	if err := os.WriteFile(signatureFile, []byte(signature), 0600); err != nil {
		return "", err
	}
	// The text of ssh-keygen names its files in dir, whose name is another one in each run.
	text := func(output string) string { return strings.ReplaceAll(output, dir+string(filepath.Separator), "") }
	var stderr bytes.Buffer
	find := exec.Command(sshKeygen.name, "-Y", "find-principals", "-s", signatureFile, "-f", allowed)
	find.Stderr = &stderr
	output, err := find.Output()
	// ssh-keygen tells of a line of the allowed signers that it does not take, such as a key that has expired, by the
	// name of the file and the number of the line. Such a line lists no key.
	unlisted := func(line string) bool { return strings.HasPrefix(line, allowed+":") }
	if err != nil {
		if verdict(err, stderr.String(), noPrincipalLine, unlisted) {
			return "", ErrUnlistedKey
		}
		return "", sshKeygen.noVerdict(err, text(stderr.String()))
	}
	principals := strings.Fields(string(output))
	if len(principals) == 0 {
		return "", sshKeygen.noVerdict(nil, text(stderr.String()))
	}
	var failures []string
	for _, principal := range principals {
		verify := exec.Command(sshKeygen.name, "-Y", "verify", "-f", allowed, "-I", principal, "-n", SSHNamespace, "-s", signatureFile)
		verify.Stdin = strings.NewReader(digest)
		output, err := verify.CombinedOutput()
		if err == nil {
			return principal, nil
		}
		if !verdict(err, string(output), notVerifiedLine, func(string) bool { return true }) {
			return "", sshKeygen.noVerdict(err, text(string(output)))
		}
		failures = append(failures, strings.TrimSpace(string(output)))
	}
	return "", fmt.Errorf("%w: %s", ErrNotCovered, strings.Join(failures, "; "))
}

// verifyOpenPGP verifies a GPG signature with gpgv, against a keyring that
// holds only the GPG keys of SIGNERS, so a key in the person's own keyring
// counts only when SIGNERS lists it. ErrUnlistedKey, ErrKeyNotValid and
// ErrNotCovered are verdicts that gpgv gives in its status lines; a run with
// no verdict, such as of a missing program, is a VerifierError.
func verifyOpenPGP(signature, digest string, signers Signers) (string, error) {
	if len(signers.openPGP) == 0 {
		return "", ErrUnlistedKey
	}
	dir, err := os.MkdirTemp("", "stego-verify-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	var keyring []byte
	for _, signer := range signers.openPGP {
		keyring = append(keyring, signer.key...)
	}
	keyringFile := filepath.Join(dir, "signers.gpg")
	signatureFile := filepath.Join(dir, "signature.asc")
	if err := os.WriteFile(keyringFile, keyring, 0600); err != nil {
		return "", err
	}
	if err := os.WriteFile(signatureFile, []byte(signature), 0600); err != nil {
		return "", err
	}
	home := filepath.Join(dir, "home")
	if err := os.Mkdir(home, 0700); err != nil {
		return "", err
	}
	var stderr bytes.Buffer
	verify := exec.Command(gpgv.name, "--homedir", home, "--status-fd", "1", "--keyring", keyringFile, signatureFile, "-")
	verify.Stdin = strings.NewReader(digest)
	verify.Stderr = &stderr
	output, runErr := verify.Output()
	// The text of gpgv names its files in dir, whose name is another one in each run.
	noVerdict := func() error {
		return gpgv.noVerdict(runErr, strings.ReplaceAll(stderr.String(), dir+string(filepath.Separator), ""))
	}
	// A program that did not run to its end gave no verdict, whatever it wrote before.
	var exit *exec.ExitError
	if runErr != nil && (!errors.As(runErr, &exit) || !exit.Exited()) {
		return "", noVerdict()
	}
	var valid, unlisted, bad, noData, failed, notValid bool
	var fingerprint string
	for _, line := range strings.Split(string(output), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "[GNUPG:]" {
			continue
		}
		switch fields[1] {
		case "VALIDSIG":
			valid = true
			fingerprint = fields[len(fields)-1]
		case "NO_PUBKEY":
			unlisted = true
		case "ERRSIG":
			if len(fields) >= 8 && fields[7] == "9" {
				unlisted = true
			}
		case "BADSIG":
			bad = true
		case "NODATA":
			// The text of the signature holds no whole OpenPGP signature.
			noData = true
		case "ERROR":
			// gpgv then gives NO_PUBKEY also for a listed key, such as when it cannot read the keyring.
			failed = true
		case "EXPKEYSIG", "REVKEYSIG", "EXPSIG":
			// gpgv gives VALIDSIG and exit status 0 also for a good signature of a key that the armored block of
			// SIGNERS marks as revoked or expired, and for a signature that has expired: such a key never counts
			// (security review of PR #475, I1).
			notValid = true
		}
	}
	if notValid && !bad {
		return "", ErrKeyNotValid
	}
	if runErr == nil && valid && !bad {
		for _, signer := range signers.openPGP {
			if strings.EqualFold(signer.fingerprint, fingerprint) {
				return signer.principal, nil
			}
		}
		return "", ErrUnlistedKey
	}
	switch {
	case failed:
		return "", noVerdict()
	case unlisted:
		return "", ErrUnlistedKey
	case bad || noData:
		return "", ErrNotCovered
	}
	return "", noVerdict()
}

// Principal gives the identity that SIGNERS lists for the key that made a
// signature over digest, or "" when the verification refuses the signature,
// such as for a key that SIGNERS does not list. It gives an error when there
// is no verdict (VerifierError), so that a caller never says that SIGNERS does
// not list a key that no program looked up.
func Principal(signature Signature, digest string, signers Signers) (string, error) {
	var principal string
	var err error
	switch signature.KeyType {
	case KeySSH:
		principal, err = verifySSH(signature.Armored, digest, signers)
	case KeyGPG:
		principal, err = verifyOpenPGP(signature.Armored, digest, signers)
	}
	if errors.Is(err, ErrUnlistedKey) || errors.Is(err, ErrNotCovered) || errors.Is(err, ErrKeyNotValid) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return principal, nil
}

// SSHSignatureKey reads the public key from an armored SSH signature, as
// ssh-keygen -Y sign writes it (the SSHSIG format of OpenSSH's PROTOCOL.sshsig):
// its SHA256 fingerprint in the form that ssh-keygen -l prints, and its line
// in the authorized keys form ("<type> <base64>"), which a SIGNERS line holds
// after the principal. It reads no file and runs no program. fill sign writes
// the fingerprint as the signer of a key that SIGNERS does not list, so the
// path of a key file never goes into fill.yaml.
func SSHSignatureKey(armored string) (fingerprint, public string, err error) {
	var body strings.Builder
	inside := false
	for _, line := range strings.Split(armored, "\n") {
		text := strings.TrimSpace(line)
		switch {
		case text == armorLines[KeySSH][0]:
			inside = true
		case text == armorLines[KeySSH][1]:
			inside = false
		case inside:
			body.WriteString(text)
		}
	}
	blob, err := base64.StdEncoding.DecodeString(body.String())
	if err != nil {
		return "", "", fmt.Errorf("the SSH signature is not base64: %w", err)
	}
	const magic = "SSHSIG"
	if len(blob) < len(magic)+4 || string(blob[:len(magic)]) != magic {
		return "", "", errors.New("the SSH signature does not start with SSHSIG")
	}
	rest := blob[len(magic)+4:]
	readString := func() ([]byte, error) {
		if len(rest) < 4 {
			return nil, errors.New("the SSH signature is cut short")
		}
		n := binary.BigEndian.Uint32(rest)
		if uint64(n) > uint64(len(rest)-4) {
			return nil, errors.New("the SSH signature is cut short")
		}
		value := rest[4 : 4+n]
		rest = rest[4+n:]
		return value, nil
	}
	key, err := readString()
	if err != nil {
		return "", "", err
	}
	rest = key
	keyType, err := readString()
	if err != nil || len(keyType) == 0 {
		return "", "", errors.New("the public key of the SSH signature has no key type")
	}
	sum := sha256.Sum256(key)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]), string(keyType) + " " + base64.StdEncoding.EncodeToString(key), nil
}

// dearmor decodes an armored OpenPGP public key block into its packets.
func dearmor(lines []string) ([]byte, error) {
	var body strings.Builder
	state := 0
	for _, line := range lines {
		text := strings.TrimSpace(line)
		switch state {
		case 0:
			if text == "-----BEGIN PGP PUBLIC KEY BLOCK-----" {
				state = 1
			}
		case 1:
			if text == "" {
				state = 2
			} else if !strings.Contains(text, ":") {
				state = 2
				body.WriteString(text)
			}
		case 2:
			if strings.HasPrefix(text, "-----END") {
				state = 3
				break
			}
			if strings.HasPrefix(text, "=") {
				continue
			}
			body.WriteString(text)
		}
	}
	if state != 3 {
		return nil, errors.New("the armored public key block is not complete")
	}
	key, err := base64.StdEncoding.DecodeString(body.String())
	if err != nil {
		return nil, fmt.Errorf("the armored public key block: %w", err)
	}
	return key, nil
}

// primaryFingerprint gives the version 4 fingerprint of the first public key
// packet of an OpenPGP key: the SHA-1 digest of the packet's body with its
// fixed header, as RFC 4880 section 12.2 states it.
func primaryFingerprint(key []byte) (string, error) {
	if len(key) < 2 || key[0]&0x80 == 0 {
		return "", errors.New("the key does not start with an OpenPGP packet")
	}
	var tag int
	var length, offset int
	if key[0]&0x40 != 0 {
		tag = int(key[0] & 0x3f)
		switch first := int(key[1]); {
		case first < 192:
			length, offset = first, 2
		case first < 224:
			if len(key) < 3 {
				return "", errors.New("the key packet is cut short")
			}
			length, offset = (first-192)<<8+int(key[2])+192, 3
		case first == 255:
			if len(key) < 6 {
				return "", errors.New("the key packet is cut short")
			}
			length, offset = int(key[2])<<24|int(key[3])<<16|int(key[4])<<8|int(key[5]), 6
		default:
			return "", errors.New("the key packet has a partial length")
		}
	} else {
		tag = int(key[0]>>2) & 0x0f
		switch key[0] & 0x03 {
		case 0:
			length, offset = int(key[1]), 2
		case 1:
			if len(key) < 3 {
				return "", errors.New("the key packet is cut short")
			}
			length, offset = int(key[1])<<8|int(key[2]), 3
		case 2:
			if len(key) < 5 {
				return "", errors.New("the key packet is cut short")
			}
			length, offset = int(key[1])<<24|int(key[2])<<16|int(key[3])<<8|int(key[4]), 5
		default:
			return "", errors.New("the key packet has an indeterminate length")
		}
	}
	if tag != 6 {
		return "", fmt.Errorf("the first packet has the tag %d, not a public key", tag)
	}
	if offset+length > len(key) || length < 1 {
		return "", errors.New("the key packet is cut short")
	}
	body := key[offset : offset+length]
	if body[0] != 4 {
		return "", fmt.Errorf("the key has the version %d; STEGO reads version 4 keys", body[0])
	}
	hash := sha1.New()
	hash.Write([]byte{0x99, byte(length >> 8), byte(length)})
	hash.Write(body)
	return strings.ToUpper(hex.EncodeToString(hash.Sum(nil))), nil
}
