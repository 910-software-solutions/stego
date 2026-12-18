package assure

import (
	"fmt"
	"go/scanner"
	"go/token"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The tests of the rules of ST-STD-TXN that a scan of the store code can hold: the tenant setting (R02), the roles
// (R03), the audit table grants (R06), money (R12) and the claim of rows (R14). Each reads the store code of the tree
// at HEAD, the Go files that are not test files, the templates of generated Go and the SQL files of the runtime
// library and of the generators, outside testdata; so run them with -count=1 after a commit. Each scan proves only
// the part of its rule that the text shows; the record of each test names the part that it does not prove.

// storeText is one file of store code: text with its comment lines blanked, and source, the file as it is.
type storeText struct {
	name   string
	text   string
	source string
}

// newStoreText gives the file of store code with the name and the text.
func newStoreText(name, data string) storeText {
	return storeText{name: name, text: withoutLineComments(data), source: data}
}

// code gives the text that the scans of grants and claims read: a Go file as it is, because goSQL reads its comments
// with go/scanner, and a line that starts with -- or // in a raw string literal can also hold the end of the literal
// and more Go code (security review sec-33b, F10); a SQL file with its comment lines blanked.
func (f storeText) code() string {
	if f.source != "" && !isSQLFile(f.name) {
		return f.source
	}
	return f.text
}

// storeTexts gives each file of store code of the runtime library and the generators.
func storeTexts(t *testing.T, tree Tree) []storeText {
	t.Helper()
	var files []storeText
	for _, name := range tree.paths() {
		if !strings.HasPrefix(name, runtimeModule+"/") && !strings.HasPrefix(name, "internal/generator/") || strings.Contains(name, "/testdata/") {
			continue
		}
		if strings.HasSuffix(name, "_test.go") || !slices.ContainsFunc([]string{".go", ".go.tmpl", ".sql", ".sql.tmpl"}, func(ext string) bool { return strings.HasSuffix(name, ext) }) {
			continue
		}
		data, _ := tree.File(name)
		files = append(files, newStoreText(name, string(data)))
	}
	if len(files) == 0 {
		t.Fatal("the tree holds no store code")
	}
	return files
}

// withoutLineComments blanks each line that is a Go or SQL comment, so a statement in a comment does not count.
func withoutLineComments(text string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if trimmed := strings.TrimSpace(line); strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "--") {
			lines[i] = ""
		}
	}
	return strings.Join(lines, "\n")
}

// lineOf gives the line of the text at the offset, trimmed, for a fault.
func lineOf(text string, offset int) string {
	start := strings.LastIndex(text[:offset], "\n") + 1
	end := strings.Index(text[offset:], "\n")
	if end < 0 {
		end = len(text) - offset
	}
	return strings.TrimSpace(text[start : offset+end])
}

// sqlEnd marks, in the SQL text of a Go file (goSQL), the end of a Go string value that a ), a comma, a semicolon or
// the end of its line follows: the end of the SQL text of a call or an assignment. sqlWords gives it as the word END.
const sqlEnd = "\x00"

// goToken is one token of a Go file, at the offsets [pos, end) of the text.
type goToken struct {
	pos, end int
	tok      token.Token
	lit      string
}

// goTokens gives the tokens of a Go file, with its comments, as go/scanner reads them. A text that is not Go, such
// as a template or a line of SQL, gives the tokens that the scanner can read; its errors do not stop the scan.
func goTokens(text string) []goToken {
	file := token.NewFileSet().AddFile("", -1, len(text))
	var s scanner.Scanner
	s.Init(file, []byte(text), func(token.Position, string) {}, scanner.ScanComments)
	var tokens []goToken
	for {
		pos, tok, lit := s.Scan()
		if tok == token.EOF {
			return tokens
		}
		at := file.Offset(pos)
		source := lit
		if source == "" {
			source = tok.String()
		}
		end := at
		if strings.HasPrefix(text[at:], source) {
			end = at + len(source)
		}
		tokens = append(tokens, goToken{at, end, tok, lit})
	}
}

// sqlText is the SQL text that a scan reads from a file of store code, with, for each byte of the text, an offset in
// the file (at). Two reads of one file, such as the reads of a Go file with each joiner, give the same offset to the
// same byte of a literal, so a fault that both reads find counts once.
type sqlText struct {
	text string
	at   []int
}

// sqlBuilder writes a sqlText.
type sqlBuilder struct {
	b  strings.Builder
	at []int
}

// write adds the text from the offset of the file; with step, each byte has its own offset, as in a copy of the file.
func (s *sqlBuilder) write(text string, offset int, step bool) {
	s.b.WriteString(text)
	for k := range len(text) {
		if step {
			s.at = append(s.at, offset+k)
		} else {
			s.at = append(s.at, offset)
		}
	}
}

// sqlPart is one operand of a Go join: the value of a string literal, or the Go text of another operand, at its
// offset in the file.
type sqlPart struct {
	text    string
	pos     int
	literal bool
}

// sqlJoiners are the texts that a read of a Go file puts between the operands of a join: none, as Go joins them, so
// a keyword or a name across the join, such as "GRANT UPD" + "ATE", is found; and a space, so a lock across a join with
// no space, such as `FOR`+`UPDATE`, is found too. The scans report the faults of both reads (security review sec-33b,
// F6).
var sqlJoiners = []string{"", " "}

// sqlReads gives the reads of a file of store code for a scan: of a SQL file, the text with no SQL comments; of a Go
// file, goSQL with each of sqlJoiners. claims tells that the read is for the scan of claims.
func sqlReads(file storeText, claims bool) []sqlText {
	code := file.code()
	if isSQLFile(file.name) {
		var s sqlBuilder
		s.write(withoutSQLComments(code), 0, true)
		return []sqlText{{s.b.String(), s.at}}
	}
	var reads []sqlText
	for _, joiner := range sqlJoiners {
		reads = append(reads, goSQL(code, claims, joiner))
	}
	return reads
}

// goSQL gives the SQL text of a Go file (security review sec-23-33, F1 and F2). It reads the file with go/scanner:
// each Go comment becomes a space; each string literal becomes its value (strconv.Unquote, so the escape \n is a new
// line, as the database reads it); the values of a join around +, also with a comment between, become one value,
// with each other operand of the join, such as RecordSchema or strconv.Itoa(n), as its Go text, and the joiner between
// the operands; and the SQL comments in each value are removed (withoutSQLComments), so a comment ends at the end of
// its value and does not hide the SQL text of another literal. For the scan of grants, a comment ends also at an
// operand that is not a literal, because the operand can hold a new line (security review sec-33b, F8); for the scan of
// claims it does not, so a SKIP LOCKED after the operand does not count. For the scan of claims, the value of a join
// that a ), a comma, a semicolon or the end of its line follows is followed by sqlEnd. The Go code outside the literals
// stays as it is, so a line of SQL text, such as a row of TestStoreScans, reads as SQL; a -- after a space in it
// removes the rest of its line, as a SQL comment does, unless a ;, a { or a } follows it, as a Go decrement (security
// review sec-33b, F7).
func goSQL(text string, claims bool, joiner string) sqlText {
	tokens := goTokens(text)
	next := func(i int) int {
		for i < len(tokens) && tokens[i].tok == token.COMMENT {
			i++
		}
		return i
	}
	value := func(t goToken) string {
		if v, err := strconv.Unquote(t.lit); err == nil {
			return v
		}
		return strings.Trim(t.lit, "`\"")
	}
	// operand gives the end of the operand of a join that starts at tokens[i]: a name, a selector, a number, and the
	// arguments of a call or an index, in brackets.
	operand := func(i int) int {
		depth := 0
		for ; i < len(tokens); i++ {
			switch tokens[i].tok {
			case token.LPAREN, token.LBRACK:
				depth++
			case token.RPAREN, token.RBRACK:
				if depth == 0 {
					return i
				}
				depth--
			case token.IDENT, token.PERIOD, token.INT, token.STRING, token.COMMENT:
			default:
				if depth == 0 {
					return i
				}
			}
		}
		return i
	}
	// decrement tells whether the -- at tokens[i] is a Go decrement: a ;, a { or a } follows it.
	decrement := func(i int) bool {
		n := next(i + 1)
		return n < len(tokens) && (tokens[n].tok == token.SEMICOLON && tokens[n].lit == ";" || tokens[n].tok == token.LBRACE || tokens[n].tok == token.RBRACE)
	}
	var s sqlBuilder
	prev := 0
	for i := 0; i < len(tokens); {
		t := tokens[i]
		if t.pos < prev {
			i++
			continue
		}
		s.write(text[prev:t.pos], prev, true)
		switch {
		case t.tok == token.COMMENT:
			s.write(" "+strings.Repeat("\n", strings.Count(t.lit, "\n")), t.pos, false)
			prev, i = t.end, i+1
		case t.tok == token.DEC && (t.pos == 0 || strings.IndexByte(" \t\n", text[t.pos-1]) >= 0) && !decrement(i):
			end := strings.IndexByte(text[t.pos:], '\n')
			if end < 0 {
				end = len(text) - t.pos
			}
			s.write(" ", t.pos, false)
			prev, i = t.pos+end, i+1
		case t.tok == token.STRING:
			parts := []sqlPart{{value(t), t.pos, true}}
			last := i
			for {
				plus := next(last + 1)
				if plus >= len(tokens) || tokens[plus].tok != token.ADD {
					break
				}
				start := next(plus + 1)
				if start < len(tokens) && tokens[start].tok == token.STRING {
					parts, last = append(parts, sqlPart{value(tokens[start]), tokens[start].pos, true}), start
					continue
				}
				end := operand(start)
				if end == start {
					break
				}
				parts, last = append(parts, sqlPart{text[tokens[start].pos:tokens[end-1].end], tokens[start].pos, false}), end-1
			}
			s.write(" ", t.pos, false)
			joinSQL(&s, parts, joiner, claims)
			s.write(" ", t.pos, false)
			if after := next(last + 1); claims && (after == len(tokens) || slices.Contains([]token.Token{token.RPAREN, token.COMMA, token.SEMICOLON}, tokens[after].tok)) {
				s.write(sqlEnd, tokens[last].pos, false)
			}
			prev, i = tokens[last].end, last+1
		default:
			s.write(text[t.pos:t.end], t.pos, true)
			prev, i = t.end, i+1
		}
	}
	s.write(text[min(prev, len(text)):], prev, true)
	return sqlText{s.b.String(), s.at}
}

// joinSQL writes the value of a Go join with the joiner between its operands and no SQL comments. With claims, a
// comment can continue across each operand. Else the join is read two ways: whole, and in runs of literals between
// operands that are not literals, so that a comment ends at such an operand (security review sec-33b, F8). A byte is
// a comment only when both reads say so, because a quote that one run opens can end in a later run (sec-33c, F13).
func joinSQL(s *sqlBuilder, parts []sqlPart, joiner string, claims bool) {
	var joined sqlBuilder
	var bounds [][2]int // the offsets in the joined text of each operand that is not a literal
	for k, part := range parts {
		if k > 0 {
			joined.write(joiner, part.pos, false)
		}
		if !part.literal {
			bounds = append(bounds, [2]int{joined.b.Len(), joined.b.Len() + len(part.text)})
		}
		joined.write(part.text, part.pos, true)
	}
	text := joined.b.String()
	if claims || len(bounds) == 0 {
		s.b.WriteString(withoutSQLComments(text))
		s.at = append(s.at, joined.at...)
		return
	}
	var seg strings.Builder
	from := 0
	for _, bound := range append(bounds, [2]int{len(text), len(text)}) {
		seg.WriteString(withoutSQLComments(text[from:bound[0]]))
		seg.WriteString(text[bound[0]:bound[1]])
		from = bound[1]
	}
	whole, part := []byte(withoutSQLComments(text)), seg.String()
	for k := range whole {
		if whole[k] == ' ' {
			whole[k] = part[k]
		}
	}
	s.b.Write(whole)
	s.at = append(s.at, joined.at...)
}

// dollarTag finds the start of a dollar quoted string of PostgreSQL, $$ or $tag$. A byte 0x80 or more can be part of
// a tag, as in PostgreSQL (security review sec-33c, F12).
var dollarTag = regexp.MustCompile(`^\$(?:(?:[A-Za-z_]|[^\x00-\x7f])(?:[A-Za-z0-9_]|[^\x00-\x7f])*)?\$`)

// isWordByte tells whether the byte can be part of a name of PostgreSQL. PostgreSQL takes each byte 0x80 or more in a
// name (security review sec-33c, F12).
func isWordByte(c byte) bool {
	return c >= 0x80 || c == '_' || c == '$' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9'
}

// withoutSQLComments gives SQL text with each byte of each block comment and each -- comment replaced by a space,
// and each new line of a comment kept, so the text has the same length and the same lines; a comment that does not
// end, ends at the end of the text. It reads the text as PostgreSQL does (security review sec-33b, F5): a -- or a /*
// in a quoted string, a quoted name or a dollar quoted string ($$ ... $$ or $tag$ ... $tag$) is not a comment; in a
// string with E before its quote, a backslash escapes the next byte, so \' does not end it; a doubled quote is a quote
// in the string or the quoted name, also in an E string (security review sec-33c, F11); and block comments nest, so a
// block comment ends at the */ of its own depth.
func withoutSQLComments(text string) string {
	b := []byte(text)
	blank := func(from, to int) {
		for k := from; k < to; k++ {
			if b[k] != '\n' {
				b[k] = ' '
			}
		}
	}
	for i := 0; i < len(text); {
		c := text[i]
		switch {
		case c == '\'' || c == '"':
			escapes := c == '\'' && i > 0 && (text[i-1] == 'E' || text[i-1] == 'e') && (i == 1 || !isWordByte(text[i-2]))
			j := i + 1
			for j < len(text) && (text[j] != c || j+1 < len(text) && text[j+1] == c) {
				if text[j] == c {
					j++
				} else if escapes && text[j] == '\\' {
					j++
				}
				j++
			}
			i = min(j+1, len(text))
		case c == '$' && (i == 0 || !isWordByte(text[i-1])) && dollarTag.MatchString(text[i:]):
			tag := dollarTag.FindString(text[i:])
			if end := strings.Index(text[i+len(tag):], tag); end >= 0 {
				i += len(tag) + end + len(tag)
			} else {
				i = len(text)
			}
		case strings.HasPrefix(text[i:], "/*"):
			depth, j := 1, i+2
			for j < len(text) && depth > 0 {
				switch {
				case strings.HasPrefix(text[j:], "/*"):
					depth, j = depth+1, j+2
				case strings.HasPrefix(text[j:], "*/"):
					depth, j = depth-1, j+2
				default:
					j++
				}
			}
			blank(i, j)
			i = j
		case strings.HasPrefix(text[i:], "--"):
			end := strings.IndexByte(text[i:], '\n')
			if end < 0 {
				end = len(text) - i
			}
			blank(i, i+end)
			i += end
		default:
			i++
		}
	}
	return string(b)
}

// isSQLFile tells whether a file of store code is SQL text, not Go.
func isSQLFile(name string) bool {
	return strings.HasSuffix(name, ".sql") || strings.HasSuffix(name, ".sql.tmpl")
}

// A claim of rows: a SELECT that takes a batch of rows to work on, with a LIMIT or a FETCH FIRST and a row lock (FOR
// UPDATE, FOR NO KEY UPDATE, FOR SHARE or FOR KEY SHARE) at the same level of the statement, in either order (the
// lock before the limit, FETCH FIRST and FOR SHARE are from the security review of PR #504, L3). A lock of one row by its key (FOR UPDATE with
// no LIMIT) is not a claim. The scan reads the words of the text (sqlWords): it reads across lines, comments, quoted
// names, Go string joins and any limit value, such as LIMIT 32, LIMIT $1, LIMIT (n), LIMIT @n, LIMIT %d or LIMIT " +
// strconv.Itoa(n) + ", and an OFFSET after the limit (security review of the store scans, sec-10). It is not a SQL
// parser: a claim whose LIMIT is more than claimReach words from its lock is not found. The lock is found in the words
// too, in any case, so a lock across a Go join or a comment, such as FOR ` + `UPDATE or FOR/**/UPDATE, is found, and a
// LIMIT of a subquery or of a WITH query of the locking SELECT makes it a claim (security review of PR #14, L3).

// claimReach is how far, in words, the scan reads from a locking clause for its LIMIT and its statement.
const claimReach = 120

// sqlWord is one word of SQL text for the claim scan: a keyword or a name, or one of ( ) , . ; as is, or END. key is
// the word in upper case, text the word as the text has it, and at its offset in the text.
type sqlWord struct {
	key, text string
	at        int
}

// sqlWords gives the words of SQL text with no comments: of a SQL file through withoutSQLComments, of a Go file
// through goSQL. The words are names and keywords, and each bracket, comma, dot and semicolon; each other character,
// such as a quote or the + of a Go join, is dropped, so OF "m" reads as OF m. sqlEnd, which goSQL writes after the
// value of a Go string literal that a ), a comma, a semicolon or the end of its line follows, gives the word END, so
// the words of Go code after the SQL text, such as the argument limit, are not read as SQL (security review of PR
// #14, L3). goSQL reads the Go literals and comments with go/scanner, so a quote in a raw string literal, in a rune
// literal or in a comment does not end or open a literal (security review sec-21-14c, L-14b), and a comment in the
// SQL text of one literal does not hide the text of another (security review sec-23-33, F2).
func sqlWords(text string) []sqlWord {
	var words []sqlWord
	for i := 0; i < len(text); {
		c := text[i]
		switch {
		case c == sqlEnd[0]:
			words = append(words, sqlWord{"END", sqlEnd, i})
			i++
		case c == '{' && strings.TrimLeft(text[i+1:min(len(text), i+1+strings.IndexByte(text[i+1:]+"\n", '\n'))], " \t\r") == "",
			c == '}' && strings.TrimLeft(text[strings.LastIndexByte(text[:i], '\n')+1:i], " \t") == "":
			// A brace that ends or starts a line opens or closes a block of Go code: the end of a statement of
			// SQL text. A brace of a template name, such as {s}.{events}, is in a line.
			words = append(words, sqlWord{"BLOCK", string(c), i})
			i++
		case c == '(' || c == ')' || c == ',' || c == '.' || c == ';':
			words = append(words, sqlWord{string(c), string(c), i})
			i++
		case c == '_' || c == '$' || c == '@' || c == '%' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9':
			j := i
			for j < len(text) && (text[j] == '_' || text[j] == '$' || text[j] == '@' || text[j] == '%' || 'a' <= text[j] && text[j] <= 'z' || 'A' <= text[j] && text[j] <= 'Z' || '0' <= text[j] && text[j] <= '9') {
				j++
			}
			words = append(words, sqlWord{strings.ToUpper(text[i:j]), text[i:j], i})
			i = j
		default:
			i++
		}
	}
	return words
}

// limitBefore tells whether the words before a locking clause, read back to the start of its SELECT, hold a LIMIT of
// that SELECT, of a subquery of it or of a WITH query before it: a batch of rows that the lock takes, also when the
// LIMIT is in a subquery (decision on the security review of PR #14, L3). The read stops at a semicolon, at a block of
// Go code (BLOCK), at the end of an earlier Go string literal (END), at the open bracket of a subquery that holds the lock, and at the SELECT of the lock, unless the
// close bracket of a WITH query is before it, so the LIMIT of another statement does not count.
func limitBefore(words []sqlWord) bool {
	depth := 0
	for i := len(words) - 1; i >= 0; i-- {
		switch words[i].key {
		case ")":
			depth++
		case "(":
			if depth == 0 {
				return false
			}
			depth--
		case ";", "BLOCK", "END":
			return false
		case "SELECT":
			if depth == 0 && (i == 0 || words[i-1].key != ")") {
				return false
			}
		case "LIMIT", "FETCH":
			return true
		}
	}
	return false
}

// lockTail reads the words after a row lock: the list of names of OF, NOWAIT, SKIP LOCKED and more locking clauses,
// then a LIMIT or a FETCH of the same SELECT, which PostgreSQL also takes after the lock. It gives whether the tail
// holds SKIP LOCKED and whether a limit follows, in any case. The read stops at the end of the Go string literal (END),
// so the Go name limit in the arguments of a call after the SQL text does not count, and at any other word. At a
// close bracket, the lock is in a subquery or a WITH query, and a LIMIT of a SELECT that holds it (outerLimit) bounds
// the rows that it locks: that is a claim too (decision on the security review sec-21-14c, L-14c).
func lockTail(words []sqlWord) (skipLocked, limit bool) {
	names := false
	for i := 0; i < len(words); i++ {
		switch words[i].key {
		case "SKIP":
			if i+1 < len(words) && words[i+1].key == "LOCKED" {
				skipLocked = true
				i++
				names = false
				continue
			}
			return skipLocked, false
		case "FOR", "NO", "KEY", "UPDATE", "SHARE", "NOWAIT":
			names = false
		case "OF":
			// The names of the list of OF follow, each of one or more words, such as "my m" or stego_outbox.m.
			names = true
		case "LIMIT", "FETCH":
			return skipLocked, true
		case ",", ".":
			if !names {
				return skipLocked, false
			}
		case ")":
			return skipLocked, outerLimit(words[i+1:])
		default:
			if !names || slices.Contains([]string{"END", "BLOCK", "(", ")", ";"}, words[i].key) {
				return skipLocked, false
			}
		}
	}
	return skipLocked, false
}

// outerLimit tells whether the words after the close bracket of a subquery or a WITH query that holds a row lock
// hold a LIMIT or a FETCH of a SELECT that holds the bracket, such as WITH c AS (... FOR UPDATE) SELECT id FROM c
// LIMIT 10. PostgreSQL reads such a query only as far as the outer SELECT needs rows, so the outer LIMIT bounds the
// rows that the lock takes. A LIMIT in another bracket, such as of another WITH query or a subquery of a join, does
// not count. The read stops at a semicolon, at a block of Go code (BLOCK) and at the end of the Go string literal (END).
func outerLimit(words []sqlWord) bool {
	depth := 0
	for _, word := range words {
		switch word.key {
		case "(":
			depth++
		case ")":
			// At depth 0, the close bracket of a further SELECT that holds the lock.
			depth = max(0, depth-1)
		case ";", "BLOCK", "END":
			return false
		case "LIMIT", "FETCH":
			if depth == 0 {
				return true
			}
		}
	}
	return false
}

// lockAt gives the index of the word after the row lock (FOR UPDATE, FOR NO KEY UPDATE, FOR SHARE or FOR KEY SHARE)
// that starts at words[i], or -1 when no lock starts there.
func lockAt(words []sqlWord, i int) int {
	if words[i].key != "FOR" {
		return -1
	}
	for _, lock := range [][]string{{"UPDATE"}, {"NO", "KEY", "UPDATE"}, {"SHARE"}, {"KEY", "SHARE"}} {
		if i+len(lock) < len(words) && slices.EqualFunc(words[i+1:i+1+len(lock)], lock, func(w sqlWord, key string) bool { return w.key == key }) {
			return i + 1 + len(lock)
		}
	}
	return -1
}

// A session-scoped advisory lock: pg_advisory_lock, pg_try_advisory_lock and their _shared forms, with no _xact.
var sessionLock = regexp.MustCompile(`(?i)pg_(try_)?advisory_lock(_shared)?\s*\(`)

// sessionLockOwners are the files whose session-scoped advisory locks serialize work that claims no outbox or job
// row, which ST-STD-TXN-R14 names: the migration job on the owner connection (service/migrate.go, the schema steps of
// postgresadapter), and the provisioning of a database by an administrator (the runtime library's pgconn/pgclient/provision.go).
var sessionLockOwners = []string{runtimeModule + "/service/migrate.go", "internal/generator/postgresadapter/generator.go",
	runtimeModule + "/pgconn/pgclient/provision.go"}

// pagedRowLocks are the files whose LIMIT ... FOR UPDATE pages application rows of one tenant to change them, not a
// queue of outbox or job rows that several workers share: the seal job of a sealed field reads a page of the rows of
// the entity, in order of its ID, to write the sealed column (ST-SUP-RP10-LC50).
var pagedRowLocks = []string{"internal/generator/postgresadapter/schema_seal.go"}

// claimFaults gives each fault of ST-STD-TXN-R14 in a file of store code, and the count of its claims.
func claimFaults(file storeText) ([]string, int) {
	var found faultSet
	claims := map[int]bool{}
	for _, read := range sqlReads(file, true) {
		words := sqlWords(read.text)
		for i, word := range words {
			end := lockAt(words, i)
			if end < 0 {
				continue
			}
			skipLocked, limitAfter := lockTail(words[end:min(len(words), end+claimReach)])
			if !limitAfter && !limitBefore(words[max(0, i-claimReach):i]) {
				continue
			}
			claims[read.at[word.at]] = true
			if !skipLocked && !slices.Contains(pagedRowLocks, file.name) {
				found.add(read.at[word.at], fmt.Sprintf("%s claims a batch of rows with a row lock and no SKIP LOCKED: %s", file.name, strings.ReplaceAll(lineOf(read.text, word.at), sqlEnd, "")))
			}
		}
	}
	faults := found.faults
	if !slices.Contains(sessionLockOwners, file.name) {
		for _, match := range sessionLock.FindAllStringIndex(file.text, -1) {
			faults = append(faults, fmt.Sprintf("%s takes a session-scoped advisory lock: %s", file.name, lineOf(file.text, match[0])))
		}
	}
	return faults, len(claims)
}

// faultSet holds the faults of the reads of one file, each once by its offset in the file.
type faultSet struct {
	at     map[int]bool
	faults []string
}

// add adds the fault at the offset, unless a fault at that offset is already in the set.
func (f *faultSet) add(offset int, fault string) {
	if f.at == nil {
		f.at = map[int]bool{}
	}
	if !f.at[offset] {
		f.at[offset] = true
		f.faults = append(f.faults, fault)
	}
}

// tenantSetConfigCall finds each set_config of app.tenant; setConfigLocal reads its third argument.
var (
	tenantSetConfigCall = regexp.MustCompile(`(?i)set_config\s*\(\s*'app\.tenant'\s*,`)
	tenantSet           = regexp.MustCompile(`(?i)\bSET\s+(SESSION\s+|LOCAL\s+)?app\.tenant\b`)
)

// setConfigLocal gives the third argument of the set_config call whose second argument starts at the offset: the
// text after the comma that ends the value at bracket depth zero, outside quotes, up to the close of the call.
func setConfigLocal(text string, offset int) (string, bool) {
	depth, quoted := 0, false
	for i := offset; i < len(text); i++ {
		c := text[i]
		switch {
		case c == '\'':
			quoted = !quoted
		case quoted:
		case c == '(':
			depth++
		case c == ')':
			if depth == 0 {
				return "", false
			}
			depth--
		case c == ',' && depth == 0:
			rest := text[i+1:]
			end := strings.Index(rest, ")")
			if end < 0 {
				return "", false
			}
			return strings.TrimSpace(rest[:end]), true
		}
	}
	return "", false
}

// tenantSetFaults gives each fault of ST-STD-TXN-R02 in the text, and the count of the sets of app.tenant.
func tenantSetFaults(name, text string) ([]string, int) {
	var faults []string
	sets := 0
	for _, match := range tenantSetConfigCall.FindAllStringIndex(text, -1) {
		sets++
		if local, ok := setConfigLocal(text, match[1]); !ok || strings.ToLower(local) != "true" {
			faults = append(faults, fmt.Sprintf("%s sets app.tenant for the session: %s", name, lineOf(text, match[0])))
		}
	}
	for _, match := range tenantSet.FindAllStringIndex(text, -1) {
		faults = append(faults, fmt.Sprintf("%s sets app.tenant with SET: %s", name, lineOf(text, match[0])))
	}
	return faults, sets
}

// A role that STEGO's code creates, with the attributes that the statement gives it: CREATE ROLE or CREATE USER, in
// SQL text, or in a format string whose attributes are an argument (%s), whose value the file sets in one flags
// variable.
var (
	createRole  = regexp.MustCompile(`(?i)CREATE\s+(?:ROLE|USER)\s+\S+\s+([A-Z% ]*)`)
	roleFlags   = regexp.MustCompile(`flags\s*:?=\s*"([A-Z ]+)"`)
	formatFlags = "%S"
	alterRole   = regexp.MustCompile(`(?i)\bALTER\s+(?:ROLE|USER)\s+\S+\s+(?:WITH\s+)?[A-Z ]*\b(SUPERUSER|BYPASSRLS)\b`)
	// A grant of a role, GRANT <roles> TO, with no ON: the member gets the privileges of the role (security review of
	// PR #504, L3).
	grantRole = regexp.MustCompile(`(?is)\bGRANT\s+((?:"?[a-z_][a-z0-9_]*"?\s*,\s*)*"?[a-z_][a-z0-9_]*"?)\s+TO\b`)
)

// powerfulRoles are the roles of PostgreSQL and of hosted PostgreSQL services whose membership gives a superuser,
// a bypass of row-level security or the files and programs of the server.
var powerfulRoles = map[string]bool{"postgres": true, "pg_read_server_files": true, "pg_write_server_files": true,
	"pg_execute_server_program": true, "pg_read_all_data": true, "pg_write_all_data": true, "pg_database_owner": true,
	"rds_superuser": true, "azure_pg_admin": true, "cloudsqlsuperuser": true, "alloydbsuperuser": true}

// roleFaults gives each fault of ST-STD-TXN-R03 in a file of store code, and the count of the roles it creates.
func roleFaults(file storeText) ([]string, int) {
	var faults []string
	var flags []string
	for _, match := range roleFlags.FindAllStringSubmatch(file.text, -1) {
		flags = append(flags, match[1])
	}
	roles := 0
	for _, match := range createRole.FindAllStringSubmatch(file.text, -1) {
		roles++
		attributes := strings.Fields(strings.ToUpper(match[1]))
		if slices.Contains(attributes, formatFlags) {
			if len(flags) != 1 {
				faults = append(faults, fmt.Sprintf("%s creates a role with attributes from an argument, and does not set them in one flags variable", file.name))
				continue
			}
			attributes = append(attributes, strings.Fields(flags[0])...)
		}
		for _, want := range []string{"NOSUPERUSER", "NOBYPASSRLS"} {
			if !slices.Contains(attributes, want) {
				faults = append(faults, fmt.Sprintf("%s creates a role with no %s: %s", file.name, want, strings.TrimSpace(match[0])))
			}
		}
	}
	for _, match := range alterRole.FindAllStringIndex(file.text, -1) {
		faults = append(faults, fmt.Sprintf("%s gives a role SUPERUSER or BYPASSRLS: %s", file.name, lineOf(file.text, match[0])))
	}
	for _, match := range grantRole.FindAllStringSubmatchIndex(file.text, -1) {
		for _, role := range strings.Split(file.text[match[2]:match[3]], ",") {
			if role = strings.ToLower(strings.Trim(strings.TrimSpace(role), `"`)); powerfulRoles[role] {
				faults = append(faults, fmt.Sprintf("%s grants the role %s: %s", file.name, role, lineOf(file.text, match[0])))
			}
		}
	}
	return faults, roles
}

// An audit events table in a grant: the name of the table as the runtime names it, with its schema in any form,
// such as {s}.{events}, stego_audit.audit_event, or the Go joins RecordSchema + "." + EventsTable.
var (
	auditGrant      = regexp.MustCompile(`(?is)GRANT\s+([A-Z0-9_,()"\s]+?)\s+ON\s+(?:TABLE\s+)?([^;]{0,160}?)\s+TO\b`)
	auditEventsName = regexp.MustCompile(`(?i)\{events\}|\baudit_event\b|EventsTable|\bstego_audit_sink\b`)
	// A grant on each table of a schema, which holds the audit table when the schema is an audit schema.
	allTablesIn = regexp.MustCompile(`(?i)\bALL\s+TABLES\s+IN\s+SCHEMA\b`)
)

// auditTableFiles are the files of the runtime library whose grants on a table are all on an audit table: the
// table of the default sink, stego_audit_sink.entries, which the file names through Go joins (security review of PR
// #504, L3).
var auditTableFiles = []string{runtimeModule + "/audit/auditsink/table.go"}

// auditGrantFaults gives each grant of UPDATE, DELETE, TRUNCATE or ALL on the audit events table in a file of store
// code (review of PR #504, M5), and the count of the grants on it.
//
// It reads the SQL text of a file as sqlReads gives it: a SQL file with no comments, a Go file
// as goSQL reads it, so that a grant across a comment or a join of Go string literals, such as "GRANT INSERT, " +
// "UPDATE ON", reads as one statement (security review sec-21-14c, L-14c), and a comment in one literal, or a --
// before an escaped new line, hides no grant (security review sec-23-33, F1).
func auditGrantFaults(file storeText) ([]string, int) {
	var found faultSet
	grants := map[int]bool{}
	for _, read := range sqlReads(file, false) {
		text := read.text
		for _, match := range auditGrant.FindAllStringSubmatchIndex(text, -1) {
			target := text[match[4]:match[5]]
			onAudit := auditEventsName.MatchString(target) || slices.Contains(auditTableFiles, file.name) && !regexp.MustCompile(`(?i)^(SCHEMA|FUNCTION|SEQUENCE)\b`).MatchString(target)
			if allTablesIn.MatchString(target) {
				onAudit = onAudit || strings.HasPrefix(file.name, runtimeModule+"/audit/") || regexp.MustCompile(`(?i)audit|RecordSchema|\{s\}`).MatchString(target)
			}
			if !onAudit {
				continue
			}
			grants[read.at[match[0]]] = true
			privileges := strings.ToUpper(text[match[2]:match[3]])
			if regexp.MustCompile(`\b(UPDATE|DELETE|TRUNCATE|ALL)\b`).MatchString(privileges) {
				found.add(read.at[match[0]], fmt.Sprintf("%s grants %s on the audit table: %s", file.name, strings.TrimSpace(privileges), lineOf(text, match[0])))
			}
		}
	}
	return found.faults, len(grants)
}

// A float in SQL: a column or a cast of type double precision, real, float or float4/float8 (review of PR #504, M6).
var sqlFloat = regexp.MustCompile(`(?i)\b(double\s+precision|real|float[48]?)\b`)

// moneyCode are the folders whose code holds amounts: the money and ledger runtime and the ledger generator.
var moneyCode = []string{runtimeModule + "/money/", runtimeModule + "/ledger/", "internal/generator/ledger/"}

// moneyFaults gives each float in the money code: float32 or float64 in Go, a float type in SQL text, math/big or
// strconv.ParseFloat.
func moneyFaults(file storeText) []string {
	var faults []string
	for _, match := range regexp.MustCompile(`\bfloat(32|64)\b|"math/big"|ParseFloat\(`).FindAllStringIndex(file.text, -1) {
		faults = append(faults, fmt.Sprintf("%s holds an amount as a float: %s", file.name, lineOf(file.text, match[0])))
	}
	for _, match := range regexp.MustCompile("(?s)[`\"][^`\"]*").FindAllStringIndex(file.text, -1) {
		literal := file.text[match[0]:match[1]]
		for _, found := range sqlFloat.FindAllStringIndex(literal, -1) {
			if regexp.MustCompile(`(?i)\b(CREATE|ALTER|SELECT|INSERT|::|CAST|numeric|bigint)\b`).MatchString(literal) {
				faults = append(faults, fmt.Sprintf("%s holds an amount as a float in SQL: %s", file.name, lineOf(file.text, match[0]+found[0])))
			}
		}
	}
	return faults
}

func TestStoreScans(t *testing.T) {
	t.Run("ST-STD-TXN-R02-T02 The scan of the tenant setting tells a transaction-local set from a session set", func(t *testing.T) {
		for text, want := range map[string]int{
			`SELECT pg_catalog.set_config('app.tenant', $1, true)`:                      0,
			`PERFORM set_config('app.tenant', coalesce(saved, ''), true);`:              0,
			`PERFORM set_config('app.tenant', coalesce(saved, ''), false);`:             1,
			`SELECT set_config('app.tenant', $1, false)`:                                1,
			"SELECT set_config('app.tenant',\n  pg_catalog.format('%s', $1),\n  false)": 1,
			`SELECT set_config('app.tenant', 'a,b)', true)`:                             0,
			`SET app.tenant = 'a'`:       1,
			`SET LOCAL app.tenant = 'a'`: 1,
			// Security review of PR #504, L3: a space before the parenthesis and upper case.
			`SELECT set_config ('app.tenant', $1, false)`: 1,
			`SELECT SET_CONFIG('app.tenant', $1, FALSE)`:  1,
			`SELECT SET_CONFIG('app.tenant', $1, TRUE)`:   0,
		} {
			if faults, _ := tenantSetFaults("text", text); len(faults) != want {
				t.Errorf("%q gives %d faults, want %d: %v", text, len(faults), want, faults)
			}
		}
	})
	t.Run("ST-STD-TXN-R14-T02 The scan of claims finds a claim with no SKIP LOCKED across lines and Go string joins", func(t *testing.T) {
		for text, want := range map[string]int{
			"ORDER BY m.sequence LIMIT p_limit FOR UPDATE OF m SKIP LOCKED":       0,
			"ORDER BY m.sequence LIMIT p_limit\n  FOR UPDATE OF m\n  SKIP LOCKED": 0,
			"ORDER BY m.sequence LIMIT p_limit\n  FOR UPDATE OF m;":               1,
			"`... LIMIT 32 ` + \"FOR UPDATE\"":                                    1,
			"WHERE m.id = p_id FOR UPDATE":                                        0,
			"SELECT pg_try_advisory_lock(1)":                                      1,
			// Security review of PR #504, L3: the lock before the limit, FETCH FIRST, the share locks and the shared
			// session lock.
			"ORDER BY m.sequence FOR UPDATE OF m LIMIT 10":                               1,
			"ORDER BY m.sequence FOR UPDATE OF m SKIP LOCKED LIMIT 10":                   0,
			"ORDER BY m.sequence FETCH FIRST 10 ROWS ONLY FOR UPDATE":                    1,
			"ORDER BY m.sequence FETCH FIRST 10 ROWS ONLY FOR NO KEY UPDATE SKIP LOCKED": 0,
			"ORDER BY m.sequence LIMIT 10 FOR SHARE":                                     1,
			"ORDER BY m.sequence LIMIT 10 FOR KEY SHARE SKIP LOCKED":                     0,
			"SELECT pg_advisory_lock_shared(1)":                                          1,
			"SELECT PG_ADVISORY_LOCK (1)":                                                1,
			"SELECT pg_advisory_xact_lock(1)":                                            0,
			// The forms that the regular expression of the scan missed (security review of the store scans, sec-10).
			"SELECT id FROM q ORDER BY id LIMIT 10 OFFSET 5 FOR UPDATE":                      1,
			"SELECT id FROM q ORDER BY id FOR UPDATE NOWAIT LIMIT 10":                        1,
			`SELECT id FROM q m ORDER BY id FOR UPDATE OF "m" LIMIT 10`:                      1,
			`SELECT id FROM q m ORDER BY id LIMIT 10 FOR UPDATE OF "m" SKIP LOCKED`:          0,
			"SELECT id FROM q ORDER BY id LIMIT (n) FOR UPDATE":                              1,
			"SELECT id FROM q ORDER BY id LIMIT @n FOR UPDATE":                               1,
			"SELECT id FROM q ORDER BY id LIMIT %d FOR UPDATE":                               1,
			"`SELECT id FROM q ORDER BY id LIMIT ` + strconv.Itoa(n) + ` FOR UPDATE`":        1,
			"SELECT id FROM q ORDER BY id LIMIT 10 /* one batch */ FOR UPDATE":               1,
			"SELECT id FROM q ORDER BY id LIMIT 10 -- one batch\n  FOR UPDATE":               1,
			"SELECT id FROM q ORDER BY id LIMIT 10 FOR UPDATE OF stego_outbox.m SKIP LOCKED": 0,
			// A LIMIT of an earlier Go statement or of the arguments of the call is not a claim. The LIMIT of a subquery
			// is: the lock takes the batch of rows that it gives (decision on the security review of PR #14, L3).
			"SELECT id FROM q WHERE id IN (SELECT id FROM r LIMIT 1) FOR UPDATE":                  1,
			"read = from + ` LIMIT $2`\n\tif lock {\n\t\tlock = from + ` FOR NO KEY UPDATE`\n\t}": 0,
			"tx.QueryContext(ctx, `SELECT id FROM q WHERE id = $1 FOR UPDATE`, id, limit)":        0,
			// Security review of PR #14, L3: a trailing limit in any case, a lock across a Go join or a comment, a Go
			// comment after the SQL text, a WITH query and a quoted name with a space.
			"select id from q order by id for update limit 10":                                                              1,
			"SELECT id FROM q ORDER BY id FOR UPDATE limit 10":                                                              1,
			"SELECT id FROM q ORDER BY id FOR UPDATE Limit 10":                                                              1,
			"select id from q order by id for update fetch first 10 rows only":                                              1,
			"`SELECT id FROM q ORDER BY id LIMIT 10 FOR ` + `UPDATE`":                                                       1,
			"`SELECT id FROM q ORDER BY id LIMIT 10 FOR`+\n`UPDATE`":                                                        1,
			"SELECT id FROM q ORDER BY id LIMIT 10 FOR/**/UPDATE":                                                           1,
			"x := `SELECT id FROM q ORDER BY id LIMIT 10 FOR UPDATE` // SKIP LOCKED\n":                                      1,
			"x := `SELECT id FROM q ORDER BY id LIMIT 10 FOR UPDATE`\n\t// SKIP LOCKED\n":                                   1,
			"SELECT * FROM q WHERE id IN (SELECT id FROM q ORDER BY id LIMIT 10) FOR UPDATE":                                1,
			"WITH c AS (SELECT id FROM q ORDER BY id LIMIT 10) SELECT * FROM q JOIN c USING (id) FOR UPDATE":                1,
			"WITH c AS (SELECT id FROM q ORDER BY id LIMIT 10) SELECT * FROM q JOIN c USING (id) FOR UPDATE SKIP LOCKED":    0,
			`SELECT id FROM q m ORDER BY id FOR UPDATE OF "my m" LIMIT 10`:                                                  1,
			"SELECT id FROM q ORDER BY id LIMIT 10 FOR UPDATE SKIP\nLOCKED":                                                 0,
			"rows := q(`SELECT x FROM a LIMIT 1`)\nlock := `SELECT id FROM q WHERE id = $1 FOR UPDATE`":                     0,
			"first(`SELECT x FROM a LIMIT 1`)\nsecond(`SELECT id FROM q WHERE id = $1 FOR UPDATE`)":                         0,
			"read := `SELECT id FROM q LIMIT 1`\nlock := `FOR UPDATE`":                                                      0,
			"x := `SELECT id FROM q WHERE id = $1 FOR UPDATE`\nlimit := 10":                                                 0,
			"SELECT a FROM b LIMIT 1 UNION SELECT id FROM q WHERE id = $1 FOR UPDATE":                                       0,
			"SELECT id FROM q ORDER BY id LIMIT 10 FOR UPDATE /* SKIP LOCKED */":                                            1,
			"SELECT id FROM q ORDER BY id LIMIT 10 FOR UPDATE SKIP LOCKED; SELECT id FROM r ORDER BY id LIMIT 5 FOR UPDATE": 1,
			// Security review sec-21-14c, L-14b: a quoted name of the SQL text at the end of a line, or before a comma
			// or a bracket, does not end a raw string literal; an escaped quoted name does not end a double quote
			// literal; and a quote in a // comment or a rune literal opens no literal.
			"`SELECT id FROM q m ORDER BY id FOR UPDATE OF \"m\"\n\tLIMIT 10`":                                           1,
			"`WITH c AS (SELECT id FROM q ORDER BY id LIMIT 10)\n\tSELECT * FROM \"q\"\n\tJOIN c USING (id) FOR UPDATE`": 1,
			"`SELECT * FROM q WHERE id IN (SELECT id FROM q ORDER BY id LIMIT 10) AND (\"k\") = 1 FOR UPDATE`":           1,
			"\"SELECT id FROM q m ORDER BY id FOR UPDATE OF \\\"m\\\"\" +\n\t\" LIMIT 10\"":                              1,
			"tx.QueryContext(ctx, \"SELECT id FROM q WHERE id = $1 FOR UPDATE\", id, limit)":                             0,
			"a := 1 // see `x\nb := `SELECT id FROM q ORDER BY id LIMIT 10 FOR UPDATE` // SKIP LOCKED\n":                 1,
			"q := '`'\nb := `SELECT id FROM q ORDER BY id LIMIT 10 FOR UPDATE` // SKIP LOCKED\n":                         1,
			"q := '\\\"'\nb := `SELECT id FROM q ORDER BY id LIMIT 10 FOR UPDATE` // SKIP LOCKED\n":                      1,
			"b := `SELECT id FROM q WHERE note = '5\" disk' ORDER BY id LIMIT 10 FOR UPDATE` // SKIP LOCKED\n":           1,
			"b := \"SELECT id FROM q WHERE note = '5\\\" disk' ORDER BY id LIMIT 10 FOR UPDATE\" // SKIP LOCKED\n":       1,
			// Security review sec-21-14c, L-14c: a lock in a WITH query or a subquery with the LIMIT of the outer SELECT
			// is a claim (decision on the review). A LIMIT of another bracket does not count.
			"WITH c AS (SELECT id FROM q ORDER BY id FOR UPDATE) SELECT id FROM c LIMIT 10":                                             1,
			"SELECT id FROM (SELECT id FROM q ORDER BY id FOR UPDATE) s LIMIT 10":                                                       1,
			"SELECT id FROM (SELECT id FROM (SELECT id FROM q ORDER BY id FOR UPDATE) s) t FETCH FIRST 10 ROWS ONLY":                    1,
			"WITH c AS (SELECT id FROM q ORDER BY id FOR UPDATE SKIP LOCKED) SELECT id FROM c LIMIT 10":                                 0,
			"WITH c AS (SELECT id FROM q WHERE id = $1 FOR UPDATE), d AS (SELECT id FROM r LIMIT 1) SELECT id FROM c JOIN d USING (id)": 0,
			"SELECT id FROM (SELECT id FROM q WHERE id = $1 FOR UPDATE) s":                                                              0,
			"x := `WITH c AS (SELECT id FROM q WHERE id = $1 FOR UPDATE) SELECT id FROM c`\nlimit := 10":                                0,
			// Security review sec-23-33, F2: a comment start in one Go literal ends at the end of its literal; the
			// escape \n in a double quote literal is a new line of the SQL text; a quote in a rune literal, in a Go
			// comment or in a literal of another kind opens no literal.
			"a := \"/*\"\n// */\nb := `SELECT id FROM q ORDER BY id LIMIT 10 FOR UPDATE` // SKIP LOCKED\n":       1,
			"a := strings.HasPrefix(s, \"/*\")\nb := `SELECT id FROM q ORDER BY id LIMIT 10 FOR UPDATE`\n":       1,
			"a := \"SELECT id /* x */ FROM q ORDER BY id LIMIT 10 FOR UPDATE\"\n":                                1,
			"a := \"BEGIN; -- claim\\nSELECT id FROM q ORDER BY id LIMIT 10 FOR UPDATE\"\n":                      1,
			"a := \"BEGIN; -- claim\\nSELECT id FROM q ORDER BY id LIMIT 10 FOR UPDATE SKIP LOCKED\"\n":          0,
			"a := \"/*\"\nb := \"*/\"\nc := `SELECT id FROM q ORDER BY id LIMIT 10 FOR UPDATE` // SKIP LOCKED\n": 1,
			"a := \"`\"\nc := `SELECT id FROM q ORDER BY id LIMIT 10 FOR UPDATE` // SKIP LOCKED\n":               1,
			"a := '\\x60'\nc := `SELECT id FROM q ORDER BY id LIMIT 10 FOR UPDATE` // SKIP LOCKED\n":             1,
			"/* \" */\nc := `SELECT id FROM q ORDER BY id LIMIT 10 FOR UPDATE` // SKIP LOCKED\n":                 1,
			"c := `SELECT id FROM q ORDER BY id LIMIT 10 FOR UPDATE -- SKIP LOCKED`\n":                           1,
			"c := \"SELECT id FROM q ORDER BY id LIMIT 10 FOR UPDATE -- x\\n SKIP LOCKED\"\n":                    0,
			"c := \"SELECT id FROM q ORDER BY id LIMIT 10 FOR UPDATE \" + // SKIP LOCKED\n\t\"NOWAIT\"\n":        1,
			"c := \"SELECT id FROM q ORDER BY id LIMIT 10 FOR UPDATE -- \" + note + \" SKIP LOCKED\"\n":          1,
			"c := \"SELECT id FROM q ORDER BY id LIMIT 10 FOR UPDATE /* SKIP LOCKED\"\n":                         1,
			"tx.QueryContext(ctx, `SELECT id FROM q WHERE id = $1 FOR UPDATE` /* one row */, id, limit)":         0,
			"q(`SELECT id FROM q WHERE id = $1 FOR UPDATE` /* one row */)\nlimit := 10":                          0,
			"c := \"SELECT id FROM q ORDER BY id LIMIT 10 FOR UPDATE \" /* x */ + \"SKIP LOCKED\"\n":             0,
		} {
			if faults, _ := claimFaults(storeText{name: "text", text: text}); len(faults) != want {
				t.Errorf("%q gives %d faults, want %d: %v", text, len(faults), want, faults)
			}
		}
		// Security review sec-33b: each row is a file of store code, as storeTexts gives it. F5: a -- in a dollar
		// quoted string or in an E string, and a -- after a nested block comment, is not a comment. F6: a keyword split
		// across a join with no space. F10: a line of a raw literal that starts with -- and holds the end of the literal.
		for _, row := range []struct {
			name, text string
			want       int
		}{
			{"x.go", "a := `SELECT id FROM q ORDER BY id LIMIT 10 /* /* */ -- */ FOR UPDATE`\n", 1},
			{"x.go", "a := `SELECT id, $$ -- $$ FROM q ORDER BY id LIMIT 10\nFOR UPDATE`\n", 1},
			{"x.go", "a := `SELECT $$ -- $$, id FROM q ORDER BY id LIMIT 10 FOR UPDATE`\n", 1},
			{"x.go", "a := `SELECT E'\\' -- ', id FROM q ORDER BY id LIMIT 10 FOR UPDATE`\n", 1},
			{"x.go", "a := `SELECT 'a\\' -- ', id FROM q ORDER BY id LIMIT 10 FOR UPDATE`\n", 0},
			{"x.go", "a := `SELECT id FROM q ORDER BY id LIMIT 10 FOR UPDATE /* /* */ SKIP LOCKED */`\n", 1},
			{"x.go", "a := `SELECT $q$ $$ -- $q$, id FROM q ORDER BY id LIMIT 10 FOR UPDATE`\n", 1},
			{"x.sql", "SELECT id FROM q ORDER BY id LIMIT 10 /* /* */ -- */ FOR UPDATE;\n", 1},
			{"x.sql", "SELECT $$ -- $$, id FROM q ORDER BY id LIMIT 10 FOR UPDATE;\n", 1},
			{"x.sql", "SELECT E'\\' -- ', id FROM q ORDER BY id LIMIT 10 FOR UPDATE;\n", 1},
			{"x.sql", "SELECT $1 -- $1$\n, id FROM q ORDER BY id LIMIT 10 FOR UPDATE;\n", 1},
			{"x.go", "c := \"SELECT id FROM q m ORDER BY id LIMIT 10 FOR UPDATE OF -- \" + m + \" SKIP LOCKED\"\n", 1},
			{"x.go", "a := \"SELECT id FROM q ORDER BY id LIM\" + \"IT 10 FOR UPDATE\"\n", 1},
			{"x.go", "a := \"SELECT id FROM q ORDER BY id LIMIT 10 FOR UPD\" + \"ATE\"\n", 1},
			// The read with a space between the operands finds no SKIP LOCKED here, so the scan reports it: the union
			// of the two reads fails closed.
			{"x.go", "a := \"SELECT id FROM q ORDER BY id LIMIT 10 FOR UPDATE SKIP LOC\" + \"KED\"\n", 1},
			{"x.go", "a := `SELECT id FROM q ORDER BY id\n-- ` + \"\\nLIMIT 10 FOR UPDATE\"\n", 1},
			// Security review sec-33c, F11: a doubled quote in an E string is a quote in the same string. F12: a byte
			// 0x80 or more is part of a dollar tag. F13: a quote that a run of literals opens ends in a later run.
			{"x.sql", "SELECT E'a'' \\' -- ', id FROM q ORDER BY id LIMIT 10 FOR UPDATE;\n", 1},
			{"x.go", "a := `SELECT E'a'' \\' -- ', id FROM q ORDER BY id LIMIT 10 FOR UPDATE`\n", 1},
			{"x.sql", "SELECT $é$ -- $é$, id FROM q ORDER BY id LIMIT 10 FOR UPDATE;\n", 1},
			{"x.go", "a := \"SELECT 'a\" + x + \"b -- ', id FROM q ORDER BY id LIMIT 10 FOR UPDATE\"\n", 1},
		} {
			if faults, _ := claimFaults(newStoreText(row.name, row.text)); len(faults) != row.want {
				t.Errorf("%s %q gives %d faults, want %d: %v", row.name, row.text, len(faults), row.want, faults)
			}
		}
		// A SQL file has no Go string literal, so a quoted name at the end of a line ends nothing there.
		if faults, _ := claimFaults(storeText{name: "claim.sql", text: "SELECT id FROM q m ORDER BY id FOR UPDATE OF \"m\"\n\tLIMIT 10;"}); len(faults) != 1 {
			t.Errorf("the claim with a quoted name at the end of a line in a SQL file gives %d faults, want 1: %v", len(faults), faults)
		}
	})
	t.Run("ST-STD-TXN-R06-T02 The scan of audit grants finds a write grant on the audit table in any form of its name", func(t *testing.T) {
		for text, want := range map[string]int{
			"GRANT SELECT, INSERT ON {s}.{events} TO {role};":                        0,
			"GRANT SELECT, INSERT, UPDATE ON {s}.{events} TO {role};":                1,
			`"GRANT UPDATE, DELETE ON " + RecordSchema + "." + EventsTable + " TO "`: 1,
			"GRANT ALL ON TABLE stego_audit.audit_event TO app;":                     1,
			"GRANT SELECT, INSERT, UPDATE ON {s}.{heads} TO {role};":                 0,
			// Security review of PR #504, L3: each table of the audit schema, and the table of the default sink.
			"GRANT UPDATE ON ALL TABLES IN SCHEMA stego_audit TO app;": 1,
			"GRANT SELECT ON ALL TABLES IN SCHEMA stego_audit TO app;": 0,
			"GRANT DELETE ON stego_audit_sink.entries TO app;":         1,
			// A column grant (security review of the store scans, sec-10).
			"GRANT UPDATE (status) ON stego_audit.audit_event TO app;":         1,
			"GRANT SELECT (id, at), INSERT ON {s}.{events} TO {role};":         0,
			`GRANT UPDATE ("status") ON TABLE stego_audit.audit_event TO app;`: 1,
			// Security review of PR #14, L3: a grant across lines and tabs, as the runtime writes column grants.
			"GRANT INSERT,\n  UPDATE ON stego_audit.audit_event TO app;":             1,
			"GRANT\tUPDATE,\tDELETE ON stego_audit.audit_event TO app;":              1,
			"GRANT SELECT,\n  INSERT (id,\n\tat) ON stego_audit.audit_event TO app;": 0,
			"GRANT UPDATE (\"a b\") ON stego_audit.audit_event TO app;":              1,
			// Security review sec-21-14c, L-14c: a grant across a comment or a join of two Go string literals.
			"GRANT /* x */ UPDATE ON stego_audit.audit_event TO app;":               1,
			"GRANT UPDATE -- x\n ON stego_audit.audit_event TO app;":                1,
			"`GRANT INSERT, ` + `UPDATE ON stego_audit.audit_event TO app;`":        1,
			"\"GRANT INSERT, \" +\n\t\"DELETE ON stego_audit.audit_event TO app;\"": 1,
			"\"GRANT SELECT, \" +\n\t\"INSERT ON stego_audit.audit_event TO app;\"": 0,
			"GRANT SELECT /* , UPDATE */ ON stego_audit.audit_event TO app;":        0,
			// Security review sec-23-33, F1: a -- before the escape \n of a double quote literal ends at that new line;
			// a comment start in one Go literal ends at the end of its literal; a join of literals reads across a Go
			// comment between them.
			"db.Exec(ctx, \"BEGIN; -- grants\\nGRANT UPDATE ON stego_audit.audit_event TO app\")\n":                                       1,
			"x, q := \" --\", \"GRANT UPDATE ON stego_audit.audit_event TO app\"\n":                                                       1,
			"a := \"/*\"\nb := \"GRANT DELETE ON stego_audit.audit_event TO app\"\nc := \"*/\"\n":                                         1,
			"a := \"/* GRANT DELETE ON stego_audit.audit_event TO app */\"\n":                                                             0,
			"a := \"GRANT INSERT, \" + // x\n\t\"UPDATE ON stego_audit.audit_event TO app\"\n":                                            1,
			"a := \"GRANT INSERT, \" + /* x */ \"UPDATE ON stego_audit.audit_event TO app\"\n":                                            1,
			"a := \"GRANT INSERT, \" /* x */ + \"UPDATE ON stego_audit.audit_event TO app\"\n":                                            1,
			"a := \"GRANT SELECT ON stego_audit.audit_event TO app -- \" + note + \"; GRANT DELETE ON stego_audit.audit_event TO app\"\n": 1,
			"a := \"GRANT \" + \"INSERT, \" + \"UPDATE ON stego_audit.audit_event TO app\"\n":                                             1,
			"a := \"GRANT INSERT, \" + priv + \" ON stego_audit.audit_event TO app\"\n":                                                   0,
			"a := \"GRANT INSERT, -- x\\n UPDATE ON stego_audit.audit_event TO app\"\n":                                                   1,
			"a := `-- x\nGRANT UPDATE ON stego_audit.audit_event TO app`\n":                                                               1,
			"a := \"GRANT SELECT ON stego_audit.audit_event TO app -- , UPDATE\"\n":                                                       0,
			"a := \"GRANT SELECT ON stego_audit.audit_event TO app; SELECT '--'; GRANT DELETE ON stego_audit.audit_event TO app\"\n":      1,
		} {
			if faults, _ := auditGrantFaults(storeText{name: "text", text: text}); len(faults) != want {
				t.Errorf("%q gives %d faults, want %d: %v", text, len(faults), want, faults)
			}
		}
		// Security review sec-33b: each row is a file of store code, as storeTexts gives it. F5: a -- in a dollar
		// quoted string or in an E string, and a -- after a nested block comment, is not a comment. F6: a keyword or a
		// name split across a join with no space. F7: a Go decrement. F9: a SQL file. F10: a line of a raw literal that
		// starts with -- and holds the end of the literal.
		for _, row := range []struct {
			name, text string
			want       int
		}{
			{"x.go", "a := `/* /* */ -- */ GRANT UPDATE ON stego_audit.audit_event TO app`\n", 1},
			{"x.go", "a := `/* /* */ GRANT UPDATE ON stego_audit.audit_event TO app */`\n", 0},
			{"x.go", "a := `SELECT $$ -- $$; GRANT UPDATE ON stego_audit.audit_event TO app`\n", 1},
			{"x.go", "a := `SELECT $$x$$; -- GRANT UPDATE ON stego_audit.audit_event TO app`\n", 0},
			{"x.go", "a := `SELECT E'\\' -- '; GRANT UPDATE ON stego_audit.audit_event TO app`\n", 1},
			{"x.go", "a := `SELECT 'a\\' -- '; GRANT UPDATE ON stego_audit.audit_event TO app`\n", 0},
			{"x.sql", "/* /* */ -- */ GRANT UPDATE ON stego_audit.audit_event TO app;\n", 1},
			{"x.sql", "/* /* */ GRANT UPDATE ON stego_audit.audit_event TO app; */\n", 0},
			{"x.sql", "SELECT $$ -- $$; GRANT UPDATE ON stego_audit.audit_event TO app;\n", 1},
			{"x.sql", "SELECT $q$'$q$; GRANT UPDATE ON stego_audit.audit_event TO app; -- '\n", 1},
			{"x.sql", "SELECT E'\\' -- '; GRANT UPDATE ON stego_audit.audit_event TO app;\n", 1},
			{"x.sql", "GRANT UPDATE -- x\n ON stego_audit.audit_event TO app;\n", 1},
			{"x.sql", "GRANT SELECT /* , UPDATE */ ON stego_audit.audit_event TO app;\n", 0},
			{"x.sql", "-- GRANT UPDATE ON stego_audit.audit_event TO app;\n", 0},
			{"x.go", "a := \"GRANT UPD\" + \"ATE ON stego_audit.audit_event TO app\"\n", 1},
			{"x.go", "a := \"GRANT UPDATE ON stego_audit.audit_ev\" + \"ent TO app\"\n", 1},
			{"x.go", "a := \"GRANT SELECT, IN\" + \"SERT ON stego_audit.audit_event TO app\"\n", 0},
			{"x.go", "i --; db.Exec(ctx, \"GRANT UPDATE ON stego_audit.audit_event TO app\")\n", 1},
			{"x.go", "for i := n; i > 0; i -- { db.Exec(ctx, \"GRANT DELETE ON stego_audit.audit_event TO app\") }\n", 1},
			{"x.go", "if ok { i -- }; db.Exec(ctx, \"GRANT DELETE ON stego_audit.audit_event TO app\")\n", 1},
			{"x.go", "a := \"GRANT INSERT, \" + priv + \", UPDATE ON stego_audit.audit_event TO app\"\n", 1},
			{"x.sql", "SELECT x$y$ -- GRANT UPDATE ON stego_audit.audit_event TO app;\n", 0},
			{"x.go", "a := `SELECT 1\n-- ` + \"\\nGRANT UPDATE ON stego_audit.audit_event TO app\"\n", 1},
			{"x.go", "a := `SELECT 1\n-- `; b := `GRANT UPDATE ON stego_audit.audit_event TO app`\n", 1},
			// Security review sec-33c, F11: a doubled quote in an E string is a quote in the same string. F12: a byte
			// 0x80 or more is part of a name and of a dollar tag. F13: a quote, a block comment or a dollar quote that a
			// run of literals between Go names opens can end in a later run.
			{"x.sql", "SELECT E'a'' \\' -- '; GRANT UPDATE ON stego_audit.audit_event TO app;\n", 1},
			{"x.go", "a := `SELECT E'a'' \\' -- '; GRANT UPDATE ON stego_audit.audit_event TO app`\n", 1},
			{"x.sql", "SELECT $é$ -- $é$; GRANT UPDATE ON stego_audit.audit_event TO app;\n", 1},
			{"x.go", "a := \"SELECT $é$ -- $é$; GRANT UPDATE ON stego_audit.audit_event TO app\"\n", 1},
			{"x.sql", "SELECT 1 AS é$$, $$ -- $$; GRANT UPDATE ON stego_audit.audit_event TO app;\n", 1},
			{"x.go", "a := \"SELECT 'a\" + x + \"b -- '; GRANT UPDATE ON stego_audit.audit_event TO app\"\n", 1},
			{"x.go", "a := \"SELECT '\" + x + \"/*'; GRANT UPDATE ON stego_audit.audit_event TO app; -- */\"\n", 1},
			{"x.go", "a := \"SELECT $$\" + x + \" -- $$; GRANT UPDATE ON stego_audit.audit_event TO app\"\n", 1},
		} {
			if faults, _ := auditGrantFaults(newStoreText(row.name, row.text)); len(faults) != row.want {
				t.Errorf("%s %q gives %d faults, want %d: %v", row.name, row.text, len(faults), row.want, faults)
			}
		}
	})
	t.Run("ST-STD-TXN-R06-T02 The scan of audit grants finds a write grant on the table of the default sink in its Go joins", func(t *testing.T) {
		for text, want := range map[string]int{
			`"GRANT SELECT, INSERT ON TABLE " + table + " TO " + role,`: 0,
			`"GRANT SELECT, UPDATE ON TABLE " + table + " TO " + role,`: 1,
			`"GRANT USAGE ON SCHEMA " + Schema + " TO " + role,`:        0,
		} {
			if faults, _ := auditGrantFaults(storeText{name: runtimeModule + "/audit/auditsink/table.go", text: text}); len(faults) != want {
				t.Errorf("%q gives %d faults, want %d: %v", text, len(faults), want, faults)
			}
		}
	})
	t.Run("ST-STD-TXN-R12-T02 The scan of money finds a float in Go and in SQL", func(t *testing.T) {
		for text, want := range map[string]int{
			"var rate float64":                                         1,
			"`CREATE TABLE t (amount double precision)`":               1,
			"`CREATE TABLE t (amount bigint NOT NULL, currency text)`": 0,
			"`SELECT amount::real FROM t`":                             1,
			"// the real amount is an integer":                         0,
		} {
			if faults := moneyFaults(storeText{name: "text", text: withoutLineComments(text)}); len(faults) != want {
				t.Errorf("%q gives %d faults, want %d: %v", text, len(faults), want, faults)
			}
		}
	})
	t.Run("ST-STD-TXN-R03-T02 The scan of roles finds a role or a user with SUPERUSER or BYPASSRLS", func(t *testing.T) {
		for text, want := range map[string]int{
			"CREATE ROLE r NOLOGIN NOSUPERUSER NOBYPASSRLS;": 0,
			"CREATE ROLE r NOLOGIN NOSUPERUSER BYPASSRLS;":   1,
			"CREATE USER u SUPERUSER;":                       2,
			"ALTER ROLE r WITH BYPASSRLS;":                   1,
			// Security review of PR #504, L3: a grant of a role with the privileges of a superuser.
			"GRANT postgres TO app;":                   1,
			`GRANT app_owner, "rds_superuser" TO app;`: 1,
			"GRANT app_owner TO app_migrator;":         0,
			"GRANT SELECT ON TABLE postgres TO app;":   0,
		} {
			if faults, _ := roleFaults(storeText{name: "text", text: text}); len(faults) != want {
				t.Errorf("%q gives %d faults, want %d: %v", text, len(faults), want, faults)
			}
		}
	})
}

func TestStoreStandard(t *testing.T) {
	_, tree := readHead(t)
	files := storeTexts(t, tree)

	t.Run("ST-STD-TXN-R02-T01 The tenant setting is set only transaction-local, with set_config and true", func(t *testing.T) {
		var faults []string
		sets := 0
		for _, file := range files {
			found, n := tenantSetFaults(file.name, file.text)
			faults, sets = append(faults, found...), sets+n
		}
		if sets == 0 {
			faults = append(faults, "no file sets app.tenant, so the test reads the wrong files")
		}
		report(t, "ST-STD-TXN-R02", faults)
	})

	t.Run("ST-STD-TXN-R02-T03 Every transaction of the store code is classified, and the tenant is set only as the first statement of a transaction of that tenant", func(t *testing.T) {
		faults, found := txFaults(files, txClasses)
		faults = append(faults, lateTenantSets(files)...)
		faults = append(faults, firstStatementFaults(tree)...)
		if len(found) == 0 {
			faults = append(faults, "no file of store code opens a transaction, so the test reads the wrong files")
		}
		// The scan finds each planted form: a begin that the table does not name, a set of app.tenant after the
		// first statement, and a table entry that names no begin.
		probe := []storeText{
			newStoreText(runtimeModule+"/probe/a.go", "package probe\n\nfunc stray(ctx context.Context, db *sql.DB) {\n\ttx, _ := db.BeginTx(ctx, nil)\n\t_, _ = tx.ExecContext(ctx, \"SELECT 1\")\n\t_, _ = tx.ExecContext(ctx, \"SELECT pg_catalog.set_config('app.tenant', $1, true)\", id)\n}\n"),
			newStoreText(runtimeModule+"/probe/b.go", "package probe\n\nfunc ok(ctx context.Context, db *sql.DB, t tenant.Tenant) {\n\ttx, _ := tenant.Begin(ctx, db, t, nil)\n\t_ = telemetry.Begin(ctx, \"x\")\n}\n"),
		}
		planted, _ := txFaults(probe, map[string]txClass{runtimeModule + "/probe/c.go gone": {kind: txNoTenant}})
		planted = append(planted, lateTenantSets(probe)...)
		if len(planted) != 3 {
			faults = append(faults, fmt.Sprintf("the scan finds %d of the 3 planted faults: %v", len(planted), planted))
		}
		report(t, "ST-STD-TXN-R02", faults)
	})

	t.Run("ST-STD-TXN-R04-T01 No transaction spans tenants but the outbox relay claim, and every tenant comes from a verified source", func(t *testing.T) {
		faults, found := txFaults(files, txClasses)
		for key, class := range found {
			if class.spans {
				faults = append(faults, fmt.Sprintf("%s runs one transaction over the rows of more than one tenant, and it is not the outbox relay claim: %s", key, class.reason))
			}
		}
		for _, fault := range lateTenantSets(files) {
			faults = append(faults, "a transaction of more than one tenant, or of a tenant that it did not open for: "+fault)
		}
		sources, calls := tenantSourceFaults(files)
		faults = append(faults, sources...)
		if calls == 0 {
			faults = append(faults, "no file of store code builds a tenant, so the test reads the wrong files")
		}
		policies, relays := crossTenantPolicyFaults(files)
		faults = append(faults, policies...)
		if relays == 0 {
			faults = append(faults, "no file of store code makes the relay policies of the outbox queue, so the test reads the wrong files")
		}
		// The relay claim returns each claimed message with its tenant, read through tenant.ScanRows, and each later
		// step of the message runs in a transaction of tenant.Begin for that tenant.
		queue, _ := tree.File(runtimeModule + "/outbox/queue.go")
		dispatch, _ := tree.File(runtimeModule + "/outbox/dispatch.go")
		if !strings.Contains(string(queue), "t, err := tenant.ScanRows(rows, &d.ID") {
			faults = append(faults, "registry/runtime/outbox/queue.go: the relay claim does not read the tenant of each message with tenant.ScanRows")
		}
		begins := strings.Count(string(dispatch), "tenant.Begin(")
		if own := len(regexp.MustCompile(`tenant\.Begin\([A-Za-z]+, w\.queue\.db, d\.Tenant, nil\)`).FindAll(dispatch, -1)); begins == 0 || own != begins {
			faults = append(faults, "registry/runtime/outbox/dispatch.go: a step of a claimed message does not run in a transaction of tenant.Begin for the tenant of the message")
		}
		report(t, "ST-STD-TXN-R04", faults)
	})

	t.Run("ST-STD-TXN-R03-T01 Each role or user that STEGO creates is NOBYPASSRLS and NOSUPERUSER", func(t *testing.T) {
		var faults []string
		roles := 0
		for _, file := range files {
			found, n := roleFaults(file)
			faults, roles = append(faults, found...), roles+n
		}
		if roles == 0 {
			faults = append(faults, "no file creates a role, so the test reads the wrong files")
		}
		report(t, "ST-STD-TXN-R03", faults)
	})

	t.Run("ST-STD-TXN-R06-T01 No store code grants UPDATE, DELETE, TRUNCATE or ALL on the audit table, and triggers reject them", func(t *testing.T) {
		var faults []string
		grants := 0
		for _, file := range files {
			found, n := auditGrantFaults(file)
			faults, grants = append(faults, found...), grants+n
		}
		if grants == 0 {
			faults = append(faults, "no file grants a privilege on the audit table, so the test reads the wrong files")
		}
		data, _ := tree.File(auditMigration)
		for _, trigger := range []string{
			`BEFORE UPDATE OR DELETE ON {s}.{events}`,
			`BEFORE UPDATE OR DELETE OR TRUNCATE ON {s}.{events}`,
			`CREATE TRIGGER %I BEFORE UPDATE OR DELETE OR TRUNCATE ON %I.%I FOR EACH STATEMENT EXECUTE FUNCTION %I.audit_reject_change()`,
			`RAISE EXCEPTION 'the audit table rejects %', TG_OP`,
		} {
			if !strings.Contains(string(data), trigger) {
				faults = append(faults, fmt.Sprintf("%s has no %q", auditMigration, trigger))
			}
		}
		report(t, "ST-STD-TXN-R06", faults)
	})

	t.Run("ST-STD-TXN-R12-T01 No code of the money and ledger runtime or of the ledger generator holds an amount as a float", func(t *testing.T) {
		var faults []string
		read := 0
		for _, file := range files {
			if slices.ContainsFunc(moneyCode, func(folder string) bool { return strings.HasPrefix(file.name, folder) }) {
				read++
				faults = append(faults, moneyFaults(file)...)
			}
		}
		if read == 0 {
			faults = append(faults, "the tree holds no money or ledger code, so the test reads the wrong files")
		}
		report(t, "ST-STD-TXN-R12", faults)
	})

	t.Run("ST-STD-TXN-R14-T01 Each claim of rows in the runtime library and the generators skips locked rows and takes no session lock", func(t *testing.T) {
		var faults []string
		claims := 0
		for _, file := range files {
			found, n := claimFaults(file)
			faults, claims = append(faults, found...), claims+n
		}
		if claims == 0 {
			faults = append(faults, "no file of store code holds a claim of a batch of rows, so the test reads the wrong files")
		}
		report(t, "ST-STD-TXN-R14", faults)
	})
}

// auditMigration is the file of the audit runtime that creates the audit table and its triggers.
const auditMigration = runtimeModule + "/audit/jobs.go"

// The proof that the tenant is set at the start of every transaction of the store code (ST-STD-TXN-R02-T03) and
// that no worker, controller or request path runs a transaction across tenants or takes a tenant from anything but
// a verified source (ST-STD-TXN-R04-T01). Both read the store code of storeTexts.

// txSite is a place where the store code opens a transaction: its file, the function that holds it and its line.
type txSite struct {
	file, function, line string
}

// The kinds of transaction that the store code opens.
const (
	// txTenant is a transaction of tenant.Begin, whose first statement sets the tenant of its one tenant.
	txTenant = "tenant"
	// txTenantFirst is a transaction whose first statement sets the tenant with set_config('app.tenant', $1, true),
	// in the same function as the begin.
	txTenantFirst = "tenant set first"
	// txNoTenant is a transaction that sets no tenant: under the forced row-level security of each tenant-owned
	// table (ST-STD-TXN-R01) it sees and writes no row of a tenant-owned table, unless its role holds a policy of
	// its own.
	txNoTenant = "no tenant"
)

// txClass is the class of the transactions that one function of the store code opens: the kind, whether the
// transaction reads or writes the rows of more than one tenant, and why.
type txClass struct {
	kind   string
	spans  bool
	reason string
}

// txClasses classifies each function of the store code that opens a transaction with BeginTx or Begin, by file and
// function. A call of tenant.Begin needs no entry: it is txTenant. A begin that is not in the table is a fault, and so
// is an entry that names no begin, so the table follows the code.
var txClasses = map[string]txClass{
	runtimeModule + "/tenant/tx.go Begin":                   {kind: txTenant, reason: "the tenant wall: its first statement is setTenantStatement"},
	"internal/generator/tenancy/isolation.go isolationCase": {kind: txTenantFirst, reason: "the isolation suite: each case sets its tenant first, or runs with none to prove that no row is seen"},
	runtimeModule + "/audit/auditsink/table.go store": {kind: txNoTenant, spans: true,
		reason: "the default audit sink writes the entries of every tenant into stego_audit_sink.entries, a table with tenant data and no row-level security"},
	runtimeModule + "/audit/jobs.go noTenant": {kind: txNoTenant, spans: true,
		reason: "audit maintenance: audit_maintain() and the retention anchors set the tenant of each tenant in turn in one transaction"},
	runtimeModule + "/authz/relay.go raiseFloor":     {kind: txNoTenant, reason: "the floor row of authz_floor, which holds no tenant data"},
	runtimeModule + "/authz/relay.go writeWithFloor": {kind: txNoTenant, reason: "the floor row of authz_floor, which holds no tenant data"},
	runtimeModule + "/idempotency/purge.go purgeBatch": {kind: txNoTenant, spans: true,
		reason: "the purge function of the NOLOGIN purge role deletes the expired keys of every tenant in one statement (ST-SUP-RP07-LC11)"},
	runtimeModule + "/lease/backfill.go validateCheck":                   {kind: txNoTenant, reason: "VALIDATE CONSTRAINT of a schema change, a statement on the catalog"},
	runtimeModule + "/lease/backfill.go inTx":                            {kind: txNoTenant, reason: "a batch of a schema change under the lease row: the copy step sets the tenant of its batch after the fence"},
	runtimeModule + "/lease/lease.go WithToken":                          {kind: txNoTenant, reason: "the fence of the lease row of public.leases, which holds no tenant data"},
	runtimeModule + "/manifest/manifest.go check":                        {kind: txNoTenant, reason: "a read-only transaction on the catalog"},
	runtimeModule + "/service/migrate.go BeginTx":                        {kind: txNoTenant, reason: "the connection of the migration job, which runs as the owner role"},
	runtimeModule + "/service/migrate.go ownerStep":                      {kind: txNoTenant, reason: "one step of the migration job as the owner role"},
	"internal/generator/browserbackend/schema_package.go.tmpl Bootstrap": {kind: txNoTenant, reason: "the schema of the browser sessions, as the owner"},
	"internal/generator/browserbackend/schema_package.go.tmpl Verify":    {kind: txNoTenant, reason: "a read-only transaction on the catalog"},
	"internal/generator/browserbackend/store.go.tmpl create":             {kind: txNoTenant, reason: "the browser session table public.stego_browser_sessions"},
	"internal/generator/browserbackend/store.go.tmpl claimRefresh":       {kind: txNoTenant, reason: "the browser session table public.stego_browser_sessions"},
	"internal/generator/browserbackend/store.go.tmpl activate":           {kind: txNoTenant, reason: "the browser session table public.stego_browser_sessions"},
	"internal/generator/postgresadapter/schema_generation.go.tmpl inTransaction": {kind: txNoTenant,
		reason: "the schema marker, the migration ledger and the schema change steps; tenantCount and the duplicate scan set each tenant in turn in one transaction"},
	"internal/generator/postgresclient/provision.go.tmpl bootstrap": {kind: txNoTenant, reason: "the provisioning store of a dedicated server, stego_provisioning, with no tenant"},
	"internal/generator/postgresclient/provision.go.tmpl reserve":   {kind: txNoTenant, reason: "the provisioning store of a dedicated server, stego_provisioning, with no tenant"},
}

var (
	// txBeginCall finds a call that opens a transaction: BeginTx or Begin of a receiver, or Begin of package tenant.
	txBeginCall = regexp.MustCompile(`(?:\b([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*)?\b(BeginTx|Begin)\s*\(`)
	// txBeginDeclared is a line that declares BeginTx or Begin, as a function, a method or a method of an interface.
	txBeginDeclared = regexp.MustCompile(`^\s*(?:func\b|(?:BeginTx|Begin)\s*\(\s*ctx\s+context\.Context)`)
	// enclosingFunction finds the start of a function, also in the text of a template or of a Go string.
	enclosingFunction = regexp.MustCompile(`(?m)^\s*func\s*(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*[\[(]`)
	// notTransactions are the receivers of a Begin that opens no transaction, such as the span of telemetry.
	notTransactions = map[string]bool{"telemetry": true}
)

// lineNumber gives the line of the text at the offset, from 1.
func lineNumber(text string, offset int) int { return strings.Count(text[:offset], "\n") + 1 }

// functionAt gives the name of the function whose text holds the offset, or the empty string.
func functionAt(text string, offset int) string {
	name := ""
	for _, match := range enclosingFunction.FindAllStringSubmatchIndex(text[:offset], -1) {
		name = text[match[2]:match[3]]
	}
	return name
}

// txSites gives each place in a file of store code that opens a transaction.
func txSites(file storeText) []txSite {
	var sites []txSite
	for _, match := range txBeginCall.FindAllStringSubmatchIndex(file.text, -1) {
		line := lineOf(file.text, match[0])
		if txBeginDeclared.MatchString(line) {
			continue
		}
		receiver := ""
		if match[2] >= 0 {
			receiver = file.text[match[2]:match[3]]
		}
		if notTransactions[receiver] {
			continue
		}
		if receiver == "" && !strings.HasPrefix(file.name, runtimeModule+"/tenant/") {
			continue
		}
		function := functionAt(file.text, match[0])
		if receiver == "tenant" || receiver == "" && strings.HasPrefix(line, "tx, err := Begin(ctx, ") {
			function = "tenant.Begin"
		}
		sites = append(sites, txSite{file: file.name, function: function, line: fmt.Sprintf("line %d: %s", lineNumber(file.text, match[0]), line)})
	}
	return sites
}

// txFaults gives each transaction of the files that the table does not classify, and each entry of the table that
// names no transaction; and, for the classes that the test reads, the classes of the transactions found.
func txFaults(files []storeText, classes map[string]txClass) ([]string, map[string]txClass) {
	var faults []string
	found := map[string]txClass{}
	for _, file := range files {
		for _, site := range txSites(file) {
			if site.function == "tenant.Begin" {
				continue
			}
			key := site.file + " " + site.function
			class, ok := classes[key]
			if !ok {
				faults = append(faults, fmt.Sprintf("%s (%s) opens a transaction that the proof does not classify: %s", site.file, site.function, site.line))
				continue
			}
			found[key] = class
		}
	}
	for key := range classes {
		if _, ok := found[key]; !ok {
			faults = append(faults, fmt.Sprintf("the class of %s names no transaction of the store code", key))
		}
	}
	return faults, found
}

// tenantSetSites are the only places of the store code that may set app.tenant: the statement of tenant.Begin and
// the first statement of each case of the isolation suite. Each is the first statement of its transaction.
var tenantSetSites = map[string]bool{
	runtimeModule + "/tenant/tx.go":           true,
	"internal/generator/tenancy/isolation.go": true,
}

// lateTenantSets gives each set of app.tenant in the files that is not the first statement of a transaction opened
// for that one tenant: a set outside tenantSetSites, or a set in one of them that does not follow its begin.
func lateTenantSets(files []storeText) []string {
	var faults []string
	for _, file := range files {
		for _, match := range tenantSetConfigCall.FindAllStringIndex(file.text, -1) {
			if !tenantSetSites[file.name] {
				faults = append(faults, fmt.Sprintf("%s line %d sets app.tenant in a transaction that it did not open for that tenant, not as its first statement: %s",
					file.name, lineNumber(file.text, match[0]), lineOf(file.text, match[0])))
			}
		}
	}
	return faults
}

// firstStatementFaults checks that each begin of tenantSetSites sets the tenant as the first statement of its
// transaction: in tenant.Begin, the first call on tx after BeginTx runs setTenantStatement, which is a set_config of
// app.tenant with true; in the isolation suite, the first call on tx after BeginTx runs set_config('app.tenant', $1,
// true).
func firstStatementFaults(tree Tree) []string {
	var faults []string
	first := func(name, function, begin, want string) {
		data, ok := tree.File(name)
		if !ok {
			faults = append(faults, fmt.Sprintf("the tree has no %s", name))
			return
		}
		text := withoutLineComments(string(data))
		start := regexp.MustCompile(`(?m)^\s*func\s+(?:\([^)]*\)\s*)?` + function + `\s*\(`).FindStringIndex(text)
		if start == nil {
			faults = append(faults, fmt.Sprintf("%s has no function %s", name, function))
			return
		}
		body := text[start[1]:]
		if next := enclosingFunction.FindStringIndex(body); next != nil {
			body = body[:next[0]]
		}
		at := strings.Index(body, begin)
		if at < 0 {
			faults = append(faults, fmt.Sprintf("%s (%s) has no %s", name, function, begin))
			return
		}
		call := ""
		for _, found := range regexp.MustCompile(`\btx\.[A-Za-z]+\([^\n]*`).FindAllString(body[at:], -1) {
			if !strings.HasPrefix(found, "tx.Rollback()") {
				call = found
				break
			}
		}
		if !strings.HasPrefix(call, want) {
			faults = append(faults, fmt.Sprintf("%s (%s): the first statement after %s is %q, not %s", name, function, begin, call, want))
		}
	}
	first(runtimeModule+"/tenant/tx.go", "Begin", "db.BeginTx(ctx, opts)", "tx.QueryRowContext(ctx, setTenantStatement, t.id)")
	first("internal/generator/tenancy/isolation.go", "isolationCase", "db.BeginTx(ctx, nil)", `tx.ExecContext(ctx, "SELECT pg_catalog.set_config('app.tenant', $1, true)", *tenant)`)
	data, _ := tree.File(runtimeModule + "/tenant/tx.go")
	if !strings.Contains(string(data), "const setTenantStatement = \"SELECT pg_catalog.set_config('app.tenant', $1, true)\"") {
		faults = append(faults, "registry/runtime/tenant/tx.go: setTenantStatement is not SELECT pg_catalog.set_config('app.tenant', $1, true)")
	}
	data, _ = tree.File(runtimeModule + "/tenant/each.go")
	if !regexp.MustCompile(`tx, err := Begin\(ctx, db, t, nil\)\s+if err != nil \{\s+return withContextErr\(ctx, err\)\s+\}\s+if err := fn\(ctx, querier\{tx: tx\}, t\)`).Match(data) {
		faults = append(faults, "registry/runtime/tenant/each.go (runOne): the function of a tenant does not run in the transaction of Begin for that tenant")
	}
	return faults
}

var (
	// tenantNew finds a call of the constructor of a Tenant, and tenantClaim and tenantRequested its two sources of a
	// request (ST-SUP-RP04-LC01).
	tenantNew       = regexp.MustCompile(`\b(?:tenant\.)?New\(\s*`)
	tenantClaim     = regexp.MustCompile(`^(?:tenant\.)?Claim\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)`)
	tenantRequested = regexp.MustCompile(`^(?:tenant\.)?Requested\(`)
	// createPolicy finds each CREATE POLICY of the store code with its text up to the end of the statement.
	createPolicy = regexp.MustCompile(`(?is)CREATE\s+POLICY\s+([^\s;]+)\s+ON\s+([^\s;]+)([^;]*)`)
	// tenantPolicyForm is the USING of a tenant policy: the tenant column against the tenant setting, as SQL text or
	// through the names of the code that writes it.
	tenantPolicyForm = regexp.MustCompile(`(?i)tenant_id\s*=\s*(?:pg_catalog\.)?current_setting\(\s*'app\.tenant'|catalogfirst\.TenantForm|USING \(%s = %s\) WITH CHECK \(%s = %s\)`)
	// relayPolicy is a policy of the outbox relay role on the outbox queue, for SELECT, UPDATE or DELETE.
	relayPolicy = regexp.MustCompile(`(?is)^messages_relay_(select|update|delete)$`)
)

// tenantSourceFaults gives each call of the constructor of a Tenant whose source is not a verified one: outside
// package tenant, Claim of an identity that the same function takes from authn.FromContext, or Requested with a
// decision; in package tenant, the column of ScanRows, or Claim of the identity that the verifier of Middleware gave.
func tenantSourceFaults(files []storeText) ([]string, int) {
	var faults []string
	calls := 0
	for _, file := range files {
		inTenant := strings.HasPrefix(file.name, runtimeModule+"/tenant/")
		if !strings.HasSuffix(file.name, ".go") && !strings.HasSuffix(file.name, ".go.tmpl") {
			continue
		}
		for _, match := range tenantNew.FindAllStringIndex(file.text, -1) {
			prefix := file.text[max(0, match[0]-1):match[0]]
			if prefix == "." && !strings.HasPrefix(file.text[match[0]-len("tenant."):match[0]], "tenant.") {
				continue
			}
			if !inTenant && !strings.HasPrefix(file.text[match[0]:], "tenant.New(") {
				continue
			}
			if txBeginDeclared.MatchString(lineOf(file.text, match[0])) {
				continue
			}
			calls++
			arg := file.text[match[1]:]
			function := functionAt(file.text, match[0])
			body := file.text[strings.LastIndex(file.text[:match[0]], "func "):match[0]]
			switch claim := tenantClaim.FindStringSubmatch(arg); {
			case claim != nil:
				id := claim[1]
				if !strings.Contains(body, id+", ok := authn.FromContext(") && !(inTenant && strings.Contains(body, id+", err := verify(r)")) {
					faults = append(faults, fmt.Sprintf("%s (%s) builds a tenant from the claim of %s, which it does not take from a verified identity", file.name, function, id))
				}
			case tenantRequested.MatchString(arg):
			case inTenant && strings.HasPrefix(arg, "c)"):
			default:
				faults = append(faults, fmt.Sprintf("%s (%s) builds a tenant from a source that is not a verified one: %s", file.name, function, lineOf(file.text, match[0])))
			}
		}
	}
	return faults, calls
}

// crossTenantPolicyFaults gives each policy of the store code that opens the rows of more than one tenant: a policy
// whose USING is not the tenant form, other than the relay policies on stego_outbox.messages, the one statement
// that spans tenants (ST-STD-TXN-R04); and the count of the relay policies.
func crossTenantPolicyFaults(files []storeText) ([]string, int) {
	var faults []string
	relays := 0
	for _, file := range files {
		for _, read := range sqlReads(file, false) {
			for _, match := range createPolicy.FindAllStringSubmatchIndex(read.text, -1) {
				name, table, rest := read.text[match[2]:match[3]], read.text[match[4]:match[5]], read.text[match[6]:match[7]]
				if tenantPolicyForm.MatchString(rest) {
					continue
				}
				if relayPolicy.MatchString(name) && table == "stego_outbox.messages" && strings.Contains(rest, "{{relay}}") {
					relays++
					continue
				}
				faults = append(faults, fmt.Sprintf("%s: the policy %s on %s opens the rows of every tenant to one statement, and it is not the outbox relay claim", file.name, name, table))
			}
		}
	}
	return faults, relays
}
