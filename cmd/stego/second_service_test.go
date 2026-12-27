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
		if output, code := r.at("notes").compat(t, "--base", "main"); code != 1 || !strings.Contains(output, "write id: title on the line of its new name") {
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
		if output, code := clone.at("journal").compat(t, "--base", "origin/main"); code != 1 || !strings.Contains(output, "write id: title on the line of its new name") {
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
				// The new service gets its record in a repository of its own, because its apply is refused here.
				fresh := &serviceRepository{root: t.TempDir(), notes: r.notes}
				git(t, fresh.root, "init", "-q")
				fresh.declare(t, "notes", "fresh").must(t, "apply")
				if err := os.CopyFS(filepath.Join(r.root, "notes"), os.DirFS(filepath.Join(fresh.root, "notes"))); err != nil {
					t.Fatal(err)
				}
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
			{"a service that main removed, whose .stego was a symbolic link", func(t *testing.T, r *serviceRepository) string {
				r.move(t, "notes/.stego", "records")
				if err := os.Symlink("../records", filepath.Join(r.root, "notes/.stego")); err != nil {
					t.Fatal(err)
				}
				git(t, r.root, "checkout", "-q", "--orphan", "linked")
				r.commit(t, "a link from the first release on")
				git(t, r.root, "checkout", "-q", "-B", "main")
				r.remove(t, "notes")
				r.commit(t, "notes goes away")
				r.declare(t, "again", "notes")
				return "again"
			}, "main", []string{`removed the record of a release in notes, of the service "notes"`}},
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
				repository := r.copied(t)
				folder := c.change(t, repository)
				repository.refused(t, folder, c.base, append([]string{"holds no service.yaml at the path"}, c.wants...)...)
			})
		}
	})
}

// copied gives a copy of the repository, which a case can change.
func (r *serviceRepository) copied(t *testing.T) *serviceRepository {
	t.Helper()
	notes := *r.notes
	notes.parent = t.TempDir()
	copied := &serviceRepository{root: filepath.Join(notes.parent, "repository"), notes: &notes}
	if err := os.CopyFS(copied.root, os.DirFS(r.root)); err != nil {
		t.Fatal(err)
	}
	return copied
}

// refused expects compat, plan and apply to refuse the base for the service in the folder, with each text, and to
// change no file.
func (r *serviceRepository) refused(t *testing.T, folder, base string, wants ...string) {
	t.Helper()
	s := r.at(folder)
	before := tree(t, r.root)
	output, code := s.compat(t, "--base", base)
	if code != 2 {
		t.Errorf("compat: exit %d, want 2 and the refusal of the base:\n%s", code, output)
	}
	outputs := map[string]string{"compat": output}
	for _, command := range []string{"plan", "apply"} {
		stdout, stderr, err := s.stego(t, command, "--base", base)
		if err == nil {
			t.Errorf("%s: exit 0, want the refusal of the base:\n%s%s", command, stdout, stderr)
		}
		outputs[command] = stderr
	}
	for command, output := range outputs {
		for _, want := range wants {
			if !strings.Contains(output, want) {
				t.Errorf("the refusal of %s does not name %q:\n%s", command, want, output)
			}
		}
	}
	if !maps.Equal(before, tree(t, r.root)) {
		t.Error("a refused command changed a file of the repository")
	}
}

// titleRenamed gives a declaration with the stored field title renamed to heading and no schema change, which only a
// service with no release may do.
func titleRenamed(declaration string) string {
	return strings.Replace(declaration, "{name: title, type: string}", "{name: heading, type: string}", 1)
}

func TestReleaseOutOfTheBase(t *testing.T) {
	t.Parallel()
	const undeclared = "with no record of a release"
	t.Run("ST-GEN-UC14-R02-T06 A base with no record of the service is refused when a release of it is in sight", func(t *testing.T) {
		t.Parallel()
		r := newServiceRepository(t)
		for _, c := range []struct {
			name string
			// change changes the working folder and gives the folder that the check runs in and the base.
			change func(t *testing.T, r *serviceRepository) (folder, base string)
			wants  []string
		}{
			{"the .stego of the service is a symbolic link in the base", func(t *testing.T, r *serviceRepository) (string, string) {
				r.move(t, "notes/.stego", "records")
				if err := os.Symlink("../records", filepath.Join(r.root, "notes/.stego")); err != nil {
					t.Fatal(err)
				}
				r.commit(t, "a link")
				r.at("notes").write(t, "service.yaml", titleRenamed(named("notes")))
				return "notes", "main"
			}, []string{undeclared, "record of a release in notes, which cannot be read"}},
			{"a base with no release at all, while main holds one and the folder lost its record", func(t *testing.T, r *serviceRepository) (string, string) {
				r.at("notes").write(t, "service.yaml", titleRenamed(named("notes")))
				r.remove(t, "notes/.stego/state.yaml")
				return "notes", emptyBase(t, r)
			}, []string{"holds no service.yaml at the path", "refs/heads/main holds the record of a release in notes"}},
			{"a base with the declaration from before the release that main holds", func(t *testing.T, r *serviceRepository) (string, string) {
				r.remove(t, "notes/.stego/state.yaml")
				git(t, r.root, "checkout", "-q", "--orphan", "early")
				base := r.commit(t, "notes before its first release")
				git(t, r.root, "checkout", "-q", "-B", "work", "main")
				r.at("notes").write(t, "service.yaml", titleRenamed(named("notes")))
				return "notes", base
			}, []string{undeclared, "refs/heads/main holds the record of a release in notes"}},
			{"a base with a record that names no release, from before the release that main holds", func(t *testing.T, r *serviceRepository) (string, string) {
				record := r.at("notes").read(t, ".stego/state.yaml")
				format, _, _ := strings.Cut(record, "last_applied:")
				r.at("notes").write(t, ".stego/state.yaml", sealRecord(format))
				git(t, r.root, "checkout", "-q", "--orphan", "early")
				base := r.commit(t, "notes before its first release")
				git(t, r.root, "checkout", "-q", "-B", "work", "main")
				r.at("notes").write(t, "service.yaml", titleRenamed(named("notes")))
				return "notes", base
			}, []string{undeclared, "refs/heads/main holds the record of a release in notes"}},
			{"a service that moved onto a declaration that the base holds", func(t *testing.T, r *serviceRepository) (string, string) {
				if err := os.Mkdir(filepath.Join(r.root, "moved"), 0o755); err != nil {
					t.Fatal(err)
				}
				r.at("moved").write(t, "service.yaml", named("moved"))
				r.commit(t, "a declaration with no release")
				r.remove(t, "moved")
				r.move(t, "notes", "moved")
				r.remove(t, "moved/.stego/state.yaml")
				r.at("moved").write(t, "service.yaml", titleRenamed(named("moved")))
				return "moved", "main"
			}, []string{undeclared, "record of a release in notes", "no longer holds"}},
			{"a service copied with its record onto a declaration that the base holds", func(t *testing.T, r *serviceRepository) (string, string) {
				if err := os.Mkdir(filepath.Join(r.root, "copied"), 0o755); err != nil {
					t.Fatal(err)
				}
				r.at("copied").write(t, "service.yaml", named("copied"))
				r.commit(t, "a declaration with no release")
				r.remove(t, "copied")
				r.at("notes").copyService(t, "repository/copied").write(t, "service.yaml", titleRenamed(named("copied")))
				return "copied", "main"
			}, []string{undeclared, `record of a release in notes, of the service "notes"`}},
			{"a service whose record main removed", func(t *testing.T, r *serviceRepository) (string, string) {
				r.remove(t, "notes/.stego/state.yaml")
				r.commit(t, "the record goes away")
				r.at("notes").write(t, "service.yaml", titleRenamed(named("notes")))
				return "notes", "main"
			}, []string{undeclared, "removed the record of a release in notes"}},
			{"a first release that main holds, beside another service of the same name", func(t *testing.T, r *serviceRepository) (string, string) {
				r.remove(t, "notes/.stego/state.yaml")
				git(t, r.root, "checkout", "-q", "--orphan", "early")
				base := r.commit(t, "notes before its first release")
				git(t, r.root, "checkout", "-q", "main")
				r.at("notes").copyService(t, "repository/other")
				r.commit(t, "two services of one name")
				return "notes", base
			}, []string{undeclared, "refs/heads/main holds the record of a release in other"}},
			{"a service that main removed, back with its record in a clone with a cut history", func(t *testing.T, r *serviceRepository) (string, string) {
				r.move(t, "notes", "../removed")
				if err := os.WriteFile(filepath.Join(r.root, "README"), []byte("no service\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				r.commit(t, "main removes notes")
				removed := filepath.Join(filepath.Dir(r.root), "removed")
				r.root = r.clone(t, "--depth", "1").root
				r.move(t, removed, "notes")
				r.at("notes").write(t, "service.yaml", titleRenamed(named("notes")))
				return "notes", "origin/main"
			}, []string{"holds no service.yaml at the path", "the history of this clone is cut", "git fetch --unshallow"}},
			{"a clone with a cut history, where the base holds another release", func(t *testing.T, r *serviceRepository) (string, string) {
				r.declare(t, "orders", "orders")
				r.commit(t, "orders with no release")
				r.root = r.clone(t, "--depth", "1").root
				r.at("orders").write(t, "service.yaml", titleRenamed(named("orders")))
				return "orders", "origin/main"
			}, []string{undeclared, "the history of this clone is cut", "git fetch --unshallow"}},
		} {
			t.Run(c.name, func(t *testing.T) {
				repository := r.copied(t)
				folder, base := c.change(t, repository)
				repository.refused(t, folder, base, c.wants...)
			})
		}
	})

	t.Run("ST-GEN-UC14-R02-T07 A service with no release in sight is free, also in a clone with a cut history or no default branch, and after its first release came to main", func(t *testing.T) {
		t.Parallel()
		// main holds the declaration of notes with no record, and the branch work changes a stored field and applies it.
		r := newServiceRepository(t)
		record := r.at("notes").read(t, ".stego/state.yaml")
		r.remove(t, "notes/.stego/state.yaml")
		git(t, r.root, "checkout", "-q", "--orphan", "early")
		early := r.commit(t, "notes before its first release")
		git(t, r.root, "branch", "-f", "main")
		git(t, r.root, "checkout", "-q", "-b", "work")
		r.at("notes").write(t, "service.yaml", titleRenamed(named("notes")))
		r.at("notes").must(t, "apply", "--replace-hand-edits")
		r.commit(t, "the first release of notes")
		free := func(t *testing.T, s *smallService, base string) {
			t.Helper()
			if output, code := s.compat(t, "--base", base); code != 0 || !strings.Contains(output, "No fault: the base holds no record") {
				t.Errorf("compat: exit %d, want 0 and no record at the base:\n%s", code, output)
			}
			s.must(t, "plan", "--base", base)
		}
		t.Run("a branch with the first release", func(t *testing.T) { free(t, r.at("notes"), "main") })
		t.Run("a new name before the first release", func(t *testing.T) {
			renamed := r.copied(t).at("notes")
			// The record of the author's own apply still names notes.
			renamed.write(t, "service.yaml", titleRenamed(named("journal")))
			free(t, renamed, "main")
		})
		t.Run("a clone with a cut history", func(t *testing.T) {
			clone := r.clone(t, "--depth", "1", "--no-single-branch")
			free(t, clone.at("notes"), "origin/main")
		})
		t.Run("a checkout with no default branch", func(t *testing.T) {
			detached := r.copied(t)
			git(t, detached.root, "checkout", "-q", "--detach")
			for _, branch := range []string{"main", "work"} {
				git(t, detached.root, "update-ref", "-d", "refs/heads/"+branch)
			}
			free(t, detached.at("notes"), early)
		})
		t.Run("a base with no commit in common", func(t *testing.T) {
			free(t, r.at("notes"), git(t, r.root, "commit-tree", early+"^{tree}", "-m", "the same files in another history"))
		})
		t.Run("the push of the first release to main", func(t *testing.T) {
			pushed := r.copied(t)
			git(t, pushed.root, "checkout", "-q", "-B", "main")
			free(t, pushed.at("notes"), early)
			// A change after it is no first release.
			pushed.at("notes").write(t, "service.yaml", named("notes"))
			pushed.refused(t, "notes", early, undeclared, "refs/heads/main holds the record of a release in notes")
		})
		t.Run("beside a released service, with its declaration on main first", func(t *testing.T) {
			beside := r.copied(t)
			beside.at("notes").write(t, ".stego/state.yaml", record)
			beside.at("notes").write(t, "service.yaml", named("notes"))
			beside.declare(t, "orders", "orders")
			beside.commit(t, "a release of notes and a declaration of orders")
			git(t, beside.root, "branch", "-f", "main")
			beside.at("orders").write(t, "service.yaml", titleRenamed(named("orders")))
			free(t, beside.at("orders"), "main")
		})
	})
}

// TestRareReleaseHistories holds the histories in which a released service moved and got another name, and the common
// commit and the default branch do not show it.
func TestRareReleaseHistories(t *testing.T) {
	t.Parallel()
	// squashed has the service tags on main by a squash merge, and on the branch work, which goes on, by its own commit.
	squashed := func(t *testing.T) *serviceRepository {
		r := newServiceRepository(t)
		git(t, r.root, "checkout", "-q", "-b", "work")
		r.declare(t, "tags", "tags").must(t, "apply")
		r.commit(t, "tags")
		git(t, r.root, "checkout", "-q", "main")
		git(t, r.root, "merge", "-q", "--squash", "work")
		git(t, r.root, "commit", "-q", "-m", "tags, squashed")
		git(t, r.root, "checkout", "-q", "work")
		return r
	}
	rename := func(t *testing.T, r *serviceRepository, from, to string) {
		r.move(t, from, to)
		r.remove(t, to+"/.stego/state.yaml")
		r.at(to).write(t, "service.yaml", titleRenamed(named(to)))
	}
	t.Run("ST-GEN-UC14-R02-T08 A branch that goes on after its squash merge and moves and renames the service is refused, and one that keeps it is free", func(t *testing.T) {
		t.Parallel()
		r := squashed(t)
		wants := []string{"holds no service.yaml at the path", `record of a release in tags, of the service "tags"`, "this branch held that folder"}
		committed := r.copied(t)
		rename(t, committed, "tags", "labels")
		committed.commit(t, "labels")
		committed.refused(t, "labels", "main", wants...)
		pending := r.copied(t)
		rename(t, pending, "tags", "labels")
		pending.refused(t, "labels", "main", wants...)

		// A new service beside it, and one after main gained another service that this branch never held, are free.
		git(t, r.root, "checkout", "-q", "main")
		r.declare(t, "orders", "orders").must(t, "apply")
		r.commit(t, "orders")
		git(t, r.root, "checkout", "-q", "work")
		r.declare(t, "labels", "labels")
		if output, code := r.at("labels").compat(t, "--base", "main"); code != 0 || !strings.Contains(output, "No fault") {
			t.Errorf("a new service on the branch: exit %d:\n%s", code, output)
		}
		// So is one beside a service that keeps its id under a new name (ST-DECL-INV125).
		r.at("notes").write(t, "service.yaml", strings.Replace(named("notes"), "name: notes\n", "name: journal\nid: notes\n", 1))
		if output, code := r.at("labels").compat(t, "--base", "main"); code != 0 || !strings.Contains(output, "No fault") {
			t.Errorf("a new service beside a renamed one: exit %d:\n%s", code, output)
		}
	})

	t.Run("ST-GEN-UC14-R02-T09 A service that holds each entity of an older release is taken as new with a warning that names the release and the id to write", func(t *testing.T) {
		t.Parallel()
		r := newServiceRepository(t)
		warned := func(t *testing.T, r *serviceRepository, folder, base, held string) {
			t.Helper()
			output, code := r.at(folder).compat(t, "--base", base)
			for _, want := range []string{"No fault", "WARNING: this service is taken as new", `each entity of the service "notes"`, held, "write id: notes in service.yaml"} {
				if code != 0 || !strings.Contains(output, want) {
					t.Errorf("compat: exit %d, want 0 and %q:\n%s", code, want, output)
				}
			}
			// The line of the warning tells that it is the released service, which the check then refuses at this path.
			r.at(folder).write(t, "service.yaml", strings.Replace(titleRenamed(named(folder)), "name: "+folder+"\n", "name: "+folder+"\nid: notes\n", 1))
			r.refused(t, folder, base, `the service "notes"`)
		}
		t.Run("a copy left at the old path", func(t *testing.T) {
			copied := r.copied(t)
			copied.at("notes").copyService(t, "repository/moved")
			copied.remove(t, "moved/.stego/state.yaml")
			copied.at("moved").write(t, "service.yaml", titleRenamed(named("moved")))
			warned(t, copied, "moved", "main", "whose release in notes is in the commit")
		})
		t.Run("a base from after the old folder was removed", func(t *testing.T) {
			later := r.copied(t)
			later.move(t, "notes", "../kept")
			later.declare(t, "orders", "orders")
			later.at("orders").write(t, "service.yaml", strings.ReplaceAll(named("orders"), "Note", "Order"))
			base := later.commit(t, "notes goes")
			rename(t, later, "../kept", "moved")
			warned(t, later, "moved", base, "was removed in the commit "+base)
		})
		t.Run("a new service with other entities", func(t *testing.T) {
			fresh := r.copied(t)
			fresh.declare(t, "orders", "orders")
			fresh.at("orders").write(t, "service.yaml", strings.ReplaceAll(named("orders"), "Note", "Order"))
			if output, code := fresh.at("orders").compat(t, "--base", "main"); code != 0 || strings.Contains(output, "taken as new") {
				t.Errorf("compat: exit %d, want 0 and no warning of an older release:\n%s", code, output)
			}
		})
	})
}
