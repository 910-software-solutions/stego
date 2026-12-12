package compiler

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/localtest"
)

func TestResourceArgumentsUseTheSelectedDatabase(t *testing.T) {
	t.Parallel()
	t.Run("ST-GEN-INV19-T a constructor resource is the service context or the selected database connection", func(t *testing.T) {
		dsn := localtest.PostgresDSN(t)
		for _, backend := range []string{"sql"} {
			t.Run(backend, func(t *testing.T) {
				wiring := &gen.Wiring{Imports: []string{"probe"}, Constructors: []string{"probe.NewProbe()"}, ConstructorResources: map[int][]gen.Resource{0: {gen.ServiceContext, gen.SQLDatabase, gen.OptionalSQLDatabase}}, ConstructorReturnsError: map[int]bool{0: true}, BackgroundTasks: []int{0}, NeedsDB: true}
				files, err := Assemble(AssemblerInput{ModuleName: "example.com/resources", GoVersion: "1.26.12", Wirings: []ComponentWiring{{Name: "probe", Wiring: wiring}}})
				if err != nil {
					t.Fatal(err)
				}
				project := t.TempDir()
				for _, file := range files {
					if err := os.WriteFile(filepath.Join(project, file.Path), file.Bytes(), 0644); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Mkdir(filepath.Join(project, "probe"), 0755); err != nil {
					t.Fatal(err)
				}
				source := `package probe
import("context";"database/sql";"errors";"time")
var ErrDone=errors.New("probe complete")
type Probe struct{}
func NewProbe(ctx context.Context, db, optional *sql.DB)(*Probe,error){
 if db!=optional{return nil,errors.New("optional pool differs")}
 if ctx==nil||db==nil{return nil,errors.New("resource is absent")}
 ctx,cancel:=context.WithTimeout(ctx,3*time.Second);defer cancel()
 var value int
 if err:=db.QueryRowContext(ctx,"SELECT 1").Scan(&value);err!=nil{return nil,err}
 if value!=1{return nil,errors.New("unexpected query result")}
 return &Probe{},nil
}
func(*Probe)Run(context.Context)error{return ErrDone}
`
				test := `package main
import("errors";"testing";"example.com/resources/probe")
func TestResources(t *testing.T){if err:=run();!errors.Is(err,probe.ErrDone){t.Fatalf("runtime resources: %v",err)}}
`
				for name, content := range map[string]string{"probe/probe.go": source, "main_test.go": test} {
					if err := os.WriteFile(filepath.Join(project, name), []byte(content), 0644); err != nil {
						t.Fatal(err)
					}
				}
				for _, args := range [][]string{{"mod", "tidy"}, {"test", "-race", "-mod=readonly", "-timeout=20s", "./..."}} {
					command := exec.Command("go", args...)
					command.Dir = project
					command.Env = localtest.GoEnv("DATABASE_URL=" + dsn)
					if output, err := command.CombinedOutput(); err != nil {
						t.Fatalf("generated %s resource test: %v\n%s", backend, err, output)
					}
					if args[0] == "mod" {
						localtest.CheckSums(t, project)
					}
				}
			})
		}
	})
}

func TestInvalidConstructorResourcesFailAssembly(t *testing.T) {
	t.Run("ST-GEN-INV19-T an invalid constructor resource stops assembly", func(t *testing.T) {
		for _, resources := range []map[int][]gen.Resource{{-1: {gen.ServiceContext}}, {1: {gen.SQLDatabase}}, {0: {"unknown"}}} {
			_, err := Assemble(AssemblerInput{ModuleName: "example.com/resources", GoVersion: "1.26.12", Wirings: []ComponentWiring{{Name: "probe", Wiring: &gen.Wiring{Constructors: []string{"probe.New()"}, ConstructorResources: resources}}}})
			if err == nil {
				t.Fatalf("invalid resources were accepted: %v", resources)
			}
		}
	})
}

func TestConstructorDependenciesMustExist(t *testing.T) {
	t.Run("ST-GEN-INV19-T a constructor dependency must resolve, or assembly stops", func(t *testing.T) {
		for _, dependency := range []string{"missing", "worker", "db", "ctx"} {
			_, err := Assemble(AssemblerInput{ModuleName: "example.com/resources", GoVersion: "1.26.12", Wirings: []ComponentWiring{{Name: "tasks", Wiring: &gen.Wiring{Imports: []string{"tasks"}, Constructors: []string{"tasks.NewWorker(" + dependency + ")"}, ConstructorDeps: map[int][]string{0: {dependency}}, BackgroundTasks: []int{0}}}}})
			// Worker services have a service context, but no implicit database.
			if dependency == "ctx" {
				if err != nil {
					t.Fatal(err)
				}
				continue
			}
			if err == nil {
				t.Fatalf("unresolved or self dependency was accepted: %s", dependency)
			}
		}
	})
}

func TestOptionalDatabaseResourceDoesNotCreatePool(t *testing.T) {
	t.Run("ST-GEN-INV19-T an optional database resource uses the selected pool and creates none", func(t *testing.T) {
		for _, backend := range []string{"", "unused", "sql"} {
			t.Run(backend, func(t *testing.T) {
				observer := &gen.Wiring{Imports: []string{"observer"}, Constructors: []string{"observer.NewObserver()"}, ConstructorResources: map[int][]gen.Resource{0: {gen.OptionalSQLDatabase}}, BackgroundTasks: []int{0}}
				provider := &gen.Wiring{Imports: []string{"provider"}, Constructors: []string{"provider.NewProvider()"}, NeedsDB: backend != ""}
				if backend == "sql" {
					provider.BackgroundTasks = []int{0}
				}
				files, err := Assemble(AssemblerInput{ModuleName: "example.com/optional", GoVersion: "1.26.12", Wirings: []ComponentWiring{{Name: "observer", Wiring: observer}, {Name: "provider", Wiring: provider}}})
				if err != nil {
					t.Fatal(err)
				}
				var source string
				for _, file := range files {
					if file.Path == "main.go" {
						source = string(file.Content)
					}
				}
				argument := "nil"
				if backend == "sql" {
					argument = "db"
				}
				if !strings.Contains(source, "observer.NewObserver("+argument+")") {
					t.Fatal("wrong optional pool argument", source)
				}
				if (backend == "" || backend == "unused") && strings.Contains(source, "DATABASE_URL") {
					t.Fatal("optional resource created database setup")
				}
			})
		}
	})
}
