package main

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// serviceRepository is one Git repository that holds the service of ST-GEN-TD03 in the folder notes, applied and
// committed on the branch main.
type serviceRepository struct {
	root  string
	notes *smallService
}

func newServiceRepository(t *testing.T) *serviceRepository {
	t.Helper()
	s := newSmallService(t)
	if err := os.RemoveAll(filepath.Join(s.service, ".git")); err != nil {
		t.Fatal(err)
	}
	r := &serviceRepository{root: filepath.Join(s.parent, "repository"), notes: s}
	if err := os.Mkdir(r.root, 0o755); err != nil {
		t.Fatal(err)
	}
	r.move(t, s.service, "notes")
	s.service = filepath.Join(r.root, "notes")
	git(t, r.root, "init", "-q")
	git(t, r.root, "symbolic-ref", "HEAD", "refs/heads/main")
	r.commit(t, "notes")
	return r
}

func (r *serviceRepository) commit(t *testing.T, message string) string {
	t.Helper()
	git(t, r.root, "add", "-A")
	git(t, r.root, "commit", "-q", "-m", message)
	return git(t, r.root, "rev-parse", "HEAD")
}

func (r *serviceRepository) move(t *testing.T, from, to string) {
	t.Helper()
	if !filepath.IsAbs(from) {
		from = filepath.Join(r.root, from)
	}
	if err := os.Rename(from, filepath.Join(r.root, to)); err != nil {
		t.Fatal(err)
	}
}

func (r *serviceRepository) remove(t *testing.T, name string) {
	t.Helper()
	if err := os.RemoveAll(filepath.Join(r.root, name)); err != nil {
		t.Fatal(err)
	}
}

// at gives the service in a folder of the repository.
func (r *serviceRepository) at(folder string) *smallService {
	s := *r.notes
	s.service = filepath.Join(r.root, folder)
	return &s
}

// named gives the declaration of ST-GEN-TD03 with another service name.
func named(name string) string {
	return strings.Replace(smallServiceDeclaration, "name: notes\n", "name: "+name+"\n", 1)
}

// declare writes a new service with its declaration and no record into a folder of the repository.
func (r *serviceRepository) declare(t *testing.T, folder, name string) *smallService {
	t.Helper()
	s := r.at(folder)
	if err := os.MkdirAll(s.service, 0o755); err != nil {
		t.Fatal(err)
	}
	s.pin(t, s.r1)
	s.must(t, "init", "--archetype", "rest-crud")
	s.write(t, "service.yaml", named(name))
	return s
}

// clone gives a clone of the repository with the arguments of git clone.
func (r *serviceRepository) clone(t *testing.T, args ...string) *serviceRepository {
	t.Helper()
	cloned := &serviceRepository{root: filepath.Join(t.TempDir(), "clone"), notes: r.notes}
	git(t, r.root, append(append([]string{"clone", "-q"}, args...), "file://"+r.root, cloned.root)...)
	return cloned
}

// emptyBase gives a commit with no file and no parent.
func emptyBase(t *testing.T, r *serviceRepository) string {
	t.Helper()
	return git(t, r.root, "commit-tree", git(t, r.root, "hash-object", "-t", "tree", "-w", "/dev/null"), "-m", "nothing")
}

func TestSecondService(t *testing.T) {
	t.Parallel()
	t.Run("ST-GEN-UC14-R02-T04 A second service beside a released one gets its first release, before and after its record is committed", func(t *testing.T) {
		t.Parallel()
		r := newServiceRepository(t)
		git(t, r.root, "checkout", "-q", "-b", "add-orders")
		orders := r.declare(t, "orders", "orders")
		orders.must(t, "plan")
		orders.must(t, "apply")
		// The record of the first apply is there now, and no release ran: the author goes on with the declaration.
		orders.write(t, "service.yaml", strings.Replace(named("orders"), "{name: title, type: string}", "{name: heading, type: string}", 1))
		orders.must(t, "apply")
		head := r.commit(t, "orders")
		check := func(t *testing.T, s *smallService, base string) {
			t.Helper()
			s.must(t, "plan", "--strict", "--base", base)
			if output, code := s.compat(t, "--base", base); code != 0 || !strings.Contains(output, "No fault: the base holds no record") || !strings.Contains(output, `WARNING: the base ref `+base) {
				t.Errorf("compat --base %s: exit %d, want 0, no record at the base and the warning of a first release:\n%s", base, code, output)
			}
		}
		check(t, orders, "main")
		orders.must(t, "plan")
		// The released service beside it keeps its check.
		r.at("notes").write(t, "service.yaml", noteFields(renamedTitle))
		if output, code := r.at("notes").compat(t, "--base", "main"); code != 1 || !strings.Contains(output, "note-title-rename") {
			t.Errorf("compat of the released service: exit %d, want 1 and the undeclared rename:\n%s", code, output)
		}
		git(t, r.root, "checkout", "-q", "--", ".")

		// main goes on while the branch waits: it gains a third service, and the branch does not hold it.
		git(t, r.root, "checkout", "-q", "main")
		r.declare(t, "tags", "tags").must(t, "apply")
		r.commit(t, "tags")
		git(t, r.root, "checkout", "-q", "add-orders")
		check(t, orders, "main")

		// main makes the first release of a service that the branch holds with no record, and the branch leaves it.
		// This history starts here, so no commit of it removed a record.
		git(t, r.root, "checkout", "-q", "--orphan", "start", head)
		git(t, r.root, "rm", "-q", "-r", "--cached", "orders")
		git(t, r.root, "rm", "-q", "--cached", "notes/.stego/state.yaml")
		git(t, r.root, "commit", "-q", "-m", "notes before its first release")
		git(t, r.root, "branch", "-f", "main")
		git(t, r.root, "checkout", "-q", "-f", "-B", "add-orders")
		r.remove(t, "notes/.stego/state.yaml")
		r.commit(t, "orders beside the declaration of notes")
		git(t, r.root, "checkout", "-q", "main")
		r.at("notes").must(t, "apply")
		r.commit(t, "the first release of notes")
		git(t, r.root, "checkout", "-q", "add-orders")
		check(t, orders, "main")

		// main moved a released service in a change of its own and removed another one: a new service with a name and a
		// folder of its own is none of them.
		git(t, r.root, "checkout", "-q", "main")
		r.declare(t, "tags", "tags").must(t, "apply")
		r.commit(t, "tags")
		r.remove(t, "tags")
		r.move(t, "notes", "journal")
		r.commit(t, "tags goes away and notes moves")
		git(t, r.root, "checkout", "-q", "-b", "add-labels")
		labels := r.declare(t, "labels", "labels")
		labels.must(t, "apply")
		r.commit(t, "labels")
		check(t, labels, "main")

		// A clone with a cut history keeps the check of a service that the base holds.
		clone := r.clone(t, "--depth", "1", "--no-single-branch")
		git(t, clone.root, "checkout", "-q", "add-labels")
		clone.at("journal").must(t, "plan", "--strict", "--base", "origin/main")
		if output, code := clone.at("journal").compat(t, "--base", "origin/main"); code != 0 {
			t.Errorf("compat of the released service in a cut history: exit %d, want 0:\n%s", code, output)
		}
		clone.at("journal").write(t, "service.yaml", noteFields(renamedTitle))
		if output, code := clone.at("journal").compat(t, "--base", "origin/main"); code != 1 || !strings.Contains(output, "note-title-rename") {
			t.Errorf("compat of the released service in a cut history: exit %d, want 1 and the undeclared rename:\n%s", code, output)
		}
	})

	t.Run("ST-GEN-UC14-R02-T05 A service that can be a released one at another path is refused, and the refusal names the folder and the cause", func(t *testing.T) {
		t.Parallel()
		r := newServiceRepository(t)
		old := git(t, r.root, "rev-parse", "HEAD")
		r.declare(t, "orders", "orders").must(t, "apply")
		released := r.commit(t, "orders")
		for _, c := range []struct {
			name string
			// change changes the working folder and gives the folder that the check runs in.
			change func(t *testing.T, r *serviceRepository) string
			base   string
			wants  []string
		}{
			{"a folder that moved with its record while another service stays", func(t *testing.T, r *serviceRepository) string {
				r.move(t, "notes", "moved")
				return "moved"
			}, released, []string{"record of a release in notes", `the service "notes"`}},
			{"a folder that moved and lost its record", func(t *testing.T, r *serviceRepository) string {
				r.move(t, "notes", "moved")
				r.remove(t, "moved/.stego/state.yaml")
				return "moved"
			}, released, []string{"record of a release in notes", `the service "notes"`}},
			{"a folder that moved, lost its record and got another service name", func(t *testing.T, r *serviceRepository) string {
				r.move(t, "notes", "moved")
				r.remove(t, "moved/.stego/state.yaml")
				r.at("moved").write(t, "service.yaml", named("moved"))
				return "moved"
			}, released, []string{"record of a release in notes", "no longer holds"}},
			{"a folder that moved and got another name, with a new service in its place", func(t *testing.T, r *serviceRepository) string {
				r.move(t, "notes", "moved")
				r.remove(t, "moved/.stego/state.yaml")
				r.at("moved").write(t, "service.yaml", named("moved"))
				r.declare(t, "notes", "fresh").must(t, "apply", "--base", emptyBase(t, r))
				return "moved"
			}, released, []string{"record of a release in notes", "no longer holds"}},
			{"a released folder that lost its record", func(t *testing.T, r *serviceRepository) string {
				r.remove(t, "notes/.stego/state.yaml")
				r.declare(t, "fresh", "fresh")
				return "fresh"
			}, released, []string{"record of a release in notes", "no longer holds"}},
			{"a copy of a folder with the same service name", func(t *testing.T, r *serviceRepository) string {
				copied := r.at("notes").copyService(t, "repository/copied")
				r.remove(t, "copied/.stego/state.yaml")
				return filepath.Base(copied.service)
			}, released, []string{"record of a release in notes", `the service "notes"`}},
			{"a copy of a folder with its record and another service name", func(t *testing.T, r *serviceRepository) string {
				copied := r.at("notes").copyService(t, "repository/copied")
				copied.write(t, "service.yaml", named("copied"))
				return filepath.Base(copied.service)
			}, released, []string{"record of the service folder names the service \"notes\"", "remove .stego/state.yaml"}},
			{"a released folder whose record cannot be read at the base", func(t *testing.T, r *serviceRepository) string {
				record := r.at("notes").read(t, ".stego/state.yaml")
				r.at("notes").write(t, ".stego/state.yaml", "format_version: 7\nlast_applied: {}\n")
				r.commit(t, "a broken record")
				r.at("notes").write(t, ".stego/state.yaml", record)
				r.declare(t, "fresh", "fresh")
				return "fresh"
			}, "HEAD", []string{"record of a release in notes, which cannot be read"}},
			{"a record of format version 1, which holds no name, of a folder that moved", func(t *testing.T, r *serviceRepository) string {
				r.at("notes").write(t, ".stego/state.yaml", "format_version: 1\nlast_applied:\n  registry_sha: r1\n  service_hash: s1\n")
				r.commit(t, "an old record")
				r.move(t, "notes", "moved")
				r.remove(t, "moved/.stego/state.yaml")
				return "moved"
			}, "HEAD", []string{`record of a release in notes, of the service "notes"`}},
			{"a release on another branch than the default one", func(t *testing.T, r *serviceRepository) string {
				git(t, r.root, "checkout", "-q", "-b", "release")
				git(t, r.root, "branch", "-f", "main", emptyBase(t, r))
				copied := r.at("notes").copyService(t, "repository/copied")
				r.remove(t, "copied/.stego/state.yaml")
				return filepath.Base(copied.service)
			}, "release", []string{"record of a release in notes", "a name of its own"}},
			{"a service that main released after the branch began, and that the branch moved and renamed", func(t *testing.T, r *serviceRepository) string {
				git(t, r.root, "rm", "-q", "--cached", "notes/.stego/state.yaml")
				git(t, r.root, "commit", "-q", "-m", "notes before its first release")
				git(t, r.root, "branch", "-f", "work")
				r.commit(t, "the first release of notes")
				git(t, r.root, "checkout", "-q", "work")
				r.move(t, "notes", "moved")
				r.at("moved").write(t, "service.yaml", named("moved"))
				return "moved"
			}, "main", []string{"record of a release in notes", "no longer holds"}},
			{"a service that main removed after the branch began", func(t *testing.T, r *serviceRepository) string {
				git(t, r.root, "branch", "work")
				r.remove(t, "notes")
				r.commit(t, "notes goes away")
				git(t, r.root, "checkout", "-q", "work")
				return "notes"
			}, "main", []string{"the common commit", "record of a release in notes"}},
			{"a history that is cut", func(t *testing.T, r *serviceRepository) string {
				git(t, r.root, "checkout", "-q", "-b", "add-fresh")
				r.declare(t, "fresh", "fresh")
				r.commit(t, "fresh")
				git(t, r.root, "checkout", "-q", "main")
				clone := r.clone(t, "--depth", "1", "--no-single-branch")
				git(t, clone.root, "checkout", "-q", "add-fresh")
				r.root = clone.root
				return "fresh"
			}, "origin/main", []string{"the history of this clone is cut", "git fetch --unshallow", "fetch-depth: 0"}},
			{"a history that is cut, in which the common commit is from before a release", func(t *testing.T, r *serviceRepository) string {
				// main releases tags, goes on, and merges a side branch from before tags. The branch moves tags.
				start := git(t, r.root, "rev-parse", "HEAD")
				r.declare(t, "tags", "tags").must(t, "apply")
				r.commit(t, "tags")
				git(t, r.root, "branch", "work")
				for range 4 {
					git(t, r.root, "commit", "-q", "--allow-empty", "-m", "main goes on")
				}
				git(t, r.root, "checkout", "-q", "-b", "side", start)
				git(t, r.root, "commit", "-q", "--allow-empty", "-m", "side")
				git(t, r.root, "checkout", "-q", "main")
				git(t, r.root, "merge", "-q", "--no-ff", "-m", "side", "side")
				git(t, r.root, "checkout", "-q", "work")
				r.move(t, "tags", "labels")
				r.remove(t, "labels/.stego/state.yaml")
				r.at("labels").write(t, "service.yaml", strings.Replace(named("labels"), "{name: title, type: string}", "{name: heading, type: string}", 1))
				r.commit(t, "labels")
				git(t, r.root, "checkout", "-q", "main")
				clone := r.clone(t, "--depth", "3", "--no-single-branch")
				git(t, clone.root, "checkout", "-q", "work")
				if common := git(t, clone.root, "merge-base", "origin/main", "work"); common != start {
					t.Fatalf("the common commit of the clone is %s, want %s from before tags", common, start)
				}
				r.root = clone.root
				return "labels"
			}, "origin/main", []string{"the history of this clone is cut", "git fetch --unshallow"}},
			{"a base with no commit in common", func(t *testing.T, r *serviceRepository) string {
				git(t, r.root, "checkout", "-q", "--orphan", "alone")
				r.declare(t, "fresh", "fresh")
				r.commit(t, "all in one commit")
				return "fresh"
			}, "main", []string{"no common commit"}},
			{"a service that main removed and that comes back at another path", func(t *testing.T, r *serviceRepository) string {
				r.at("notes").copyService(t, "repository/again")
				r.remove(t, "notes")
				r.remove(t, "again/.stego/state.yaml")
				git(t, r.root, "add", "notes")
				git(t, r.root, "commit", "-q", "-m", "notes goes away")
				return "again"
			}, "main", []string{"removed the record of a release in notes", `the service "notes"`, "name the last commit that held the service"}},
			{"a service that main removed and that comes back in its folder with its record", func(t *testing.T, r *serviceRepository) string {
				kept := r.at("notes").copyService(t, "kept")
				r.remove(t, "notes")
				r.commit(t, "notes goes away")
				r.move(t, kept.service, "notes")
				return "notes"
			}, "main", []string{"removed the record of a release in notes", `the service "notes"`}},
			{"a service that main removed, in its folder with another name", func(t *testing.T, r *serviceRepository) string {
				r.remove(t, "notes")
				r.commit(t, "notes goes away")
				r.declare(t, "notes", "fresh")
				return "notes"
			}, "main", []string{"removed the record of a release in notes"}},
			{"a service that main gained and removed after the base", func(t *testing.T, r *serviceRepository) string {
				r.remove(t, "orders")
				r.commit(t, "orders goes away")
				r.declare(t, "again", "orders")
				return "again"
			}, old, []string{"removed the record of a release in orders", `the service "orders"`}},
			{"a service that main removed in the commit of a new one, whose record is like the old one", func(t *testing.T, r *serviceRepository) string {
				r.declare(t, "journal", "journal").must(t, "apply")
				r.remove(t, "notes")
				r.commit(t, "journal in the place of notes")
				if status := git(t, r.root, "log", "-1", "--format=", "--name-status", "-M", "--", "notes/.stego/state.yaml", "journal/.stego/state.yaml"); !strings.HasPrefix(status, "R") {
					t.Fatalf("git shows no rename of the record: %s", status)
				}
				r.declare(t, "again", "notes")
				return "again"
			}, "main", []string{`removed the record of a release in notes, of the service "notes"`}},
			{"a service that another base than the default branch removed", func(t *testing.T, r *serviceRepository) string {
				git(t, r.root, "checkout", "-q", "-b", "release")
				git(t, r.root, "branch", "-f", "main", emptyBase(t, r))
				r.remove(t, "notes")
				r.commit(t, "notes goes away")
				r.declare(t, "again", "notes")
				return "again"
			}, "release", []string{"removed the record of a release in notes"}},
			{"a service that a merge removed, with settings of the user that hide it", func(t *testing.T, r *serviceRepository) string {
				git(t, r.root, "checkout", "-q", "-b", "side")
				git(t, r.root, "commit", "-q", "--allow-empty", "-m", "side")
				git(t, r.root, "checkout", "-q", "main")
				git(t, r.root, "commit", "-q", "--allow-empty", "-m", "main goes on")
				git(t, r.root, "merge", "-q", "--no-commit", "--no-ff", "side")
				git(t, r.root, "rm", "-q", "-r", "notes")
				git(t, r.root, "commit", "-q", "-m", "a merge that removes notes")
				for _, setting := range [][]string{{"log.diffMerges", "off"}, {"diff.relative", "true"}, {"color.ui", "always"}, {"log.showSignature", "true"}} {
					git(t, r.root, "config", setting[0], setting[1])
				}
				r.declare(t, "again", "notes")
				return "again"
			}, "main", []string{"removed the record of a release in notes"}},
			{"a service that main removed, whose record of format version 1 holds no name", func(t *testing.T, r *serviceRepository) string {
				r.at("notes").write(t, ".stego/state.yaml", "format_version: 1\nlast_applied:\n  registry_sha: r1\n  service_hash: s1\n")
				r.commit(t, "an old record")
				r.remove(t, "notes")
				r.commit(t, "notes goes away")
				r.declare(t, "again", "notes")
				return "again"
			}, "main", []string{`removed the record of a release in notes, of the service "notes"`}},
			{"a released folder whose .stego is a symbolic link", func(t *testing.T, r *serviceRepository) string {
				r.move(t, "notes/.stego", "records")
				if err := os.Symlink("../records", filepath.Join(r.root, "notes/.stego")); err != nil {
					t.Fatal(err)
				}
				r.commit(t, "a link")
				r.move(t, "notes", "moved")
				r.remove(t, "moved/.stego")
				r.at("moved").write(t, "service.yaml", named("moved"))
				return "moved"
			}, "HEAD", []string{"record of a release in notes, which cannot be read"}},
			{"branches of origin with no known default branch", func(t *testing.T, r *serviceRepository) string {
				git(t, r.root, "checkout", "-q", "--detach", released)
				git(t, r.root, "update-ref", "refs/remotes/origin/trunk", released)
				git(t, r.root, "update-ref", "refs/heads/main", old)
				return "orders"
			}, "main", []string{"none of them is known as its default branch", "git remote set-head origin --auto"}},
			{"a base from before a release of the service", func(t *testing.T, r *serviceRepository) string {
				return "orders"
			}, old, []string{"refs/heads/main", "record of a release in orders"}},
			{"a base from before a release of the service, with its record removed", func(t *testing.T, r *serviceRepository) string {
				r.remove(t, "orders/.stego/state.yaml")
				return "orders"
			}, old, []string{"refs/heads/main", "record of a release in orders"}},
			{"a base from before a release of the service, with its record removed and another service name", func(t *testing.T, r *serviceRepository) string {
				r.remove(t, "orders/.stego/state.yaml")
				r.at("orders").write(t, "service.yaml", named("fresh"))
				return "orders"
			}, old, []string{"refs/heads/main", "record of a release in orders"}},
			{"a local main that is older than the main of origin", func(t *testing.T, r *serviceRepository) string {
				git(t, r.root, "checkout", "-q", "--detach", released)
				git(t, r.root, "update-ref", "refs/remotes/origin/main", released)
				git(t, r.root, "update-ref", "refs/heads/main", old)
				return "orders"
			}, "main", []string{"refs/remotes/origin/main", "record of a release in orders"}},
			{"a repository with no default branch", func(t *testing.T, r *serviceRepository) string {
				git(t, r.root, "checkout", "-q", "--detach", released)
				git(t, r.root, "update-ref", "-d", "refs/heads/main")
				return "orders"
			}, old, []string{"no default branch"}},
		} {
			t.Run(c.name, func(t *testing.T) {
				folder := filepath.Join(t.TempDir(), "repository")
				copied := *r.notes
				copied.parent = filepath.Dir(folder)
				if err := os.CopyFS(folder, os.DirFS(r.root)); err != nil {
					t.Fatal(err)
				}
				repository := &serviceRepository{root: folder, notes: &copied}
				s := repository.at(c.change(t, repository))
				before := tree(t, repository.root)
				output, code := s.compat(t, "--base", c.base)
				if code != 2 || !strings.Contains(output, "holds no service.yaml at the path") {
					t.Errorf("exit %d, want 2 and the refusal of the base:\n%s", code, output)
				}
				for _, want := range c.wants {
					if !strings.Contains(output, want) {
						t.Errorf("the refusal does not name %q:\n%s", want, output)
					}
				}
				if stdout, stderr, err := s.stego(t, "apply", "--base", c.base); err == nil || !strings.Contains(stderr, "holds no service.yaml at the path") {
					t.Errorf("apply gave exit %d, want the same refusal:\n%s%s", exitCode(t, err), stdout, stderr)
				}
				if stdout, stderr, err := s.stego(t, "plan", "--base", c.base); err == nil || !strings.Contains(stderr, "holds no service.yaml at the path") {
					t.Errorf("plan gave exit %d, want the same refusal:\n%s%s", exitCode(t, err), stdout, stderr)
				}
				if !maps.Equal(before, tree(t, repository.root)) {
					t.Error("a refused command changed a file of the repository")
				}
			})
		}
	})
}
