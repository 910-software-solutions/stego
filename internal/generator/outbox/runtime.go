package outbox

import (
	"bytes"
	"fmt"
	"go/format"
	"path"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/httpsdestination"
)

// The outbox on the runtime (ST-SUP-RC18-OC30). The generated commands and queries carry all data access
// (ST-SUP-RC20-OC39), and the queue table, its policies and its relay functions come from the runtime outbox
// migration, outbox.Migration of the pinned github.com/910-software-solutions/stego/registry/runtime (ST-SUP-RP01-LC19), and this component emits only
// what varies with the declaration (ST-STD-RUNTIME-R05): the destinations of the service with their payload
// limits, the migration call with the roles, and the wiring of the queue and the worker. With the kafka-producer
// component the worker gets the Kafka destination of the runtime, kafkaoutbox (ST-SUP-RC18-OC31). It emits no queue table,
// no queue code and no worker code of its own, and no grant: the runtime migration grants the runtime role and the
// worker role what they may do, so the database access contract holds no outbox object.

// runtimeFile is the one Go file of the outbox on the runtime.
const runtimeFile = "outbox.go"

// The runtime packages that the emitted wiring imports.
const (
	runtimeOutbox      = "github.com/910-software-solutions/stego/registry/runtime/outbox"
	runtimeAudit       = "github.com/910-software-solutions/stego/registry/runtime/audit"
	runtimeAuditOutbox = "github.com/910-software-solutions/stego/registry/runtime/audit/auditoutbox"
	runtimeKafkaOutbox = "github.com/910-software-solutions/stego/registry/runtime/outbox/kafkaoutbox"
)

// kafkaComponent is the component whose change events go to Kafka through the outbox (ST-SUP-RC18-OC31).
const kafkaComponent = "kafka-producer"

// kafkaDestination is the name of the Kafka destination on the worker, kafkaoutbox.DestinationName of the runtime.
const kafkaDestination = "kafka"

// auditComponent is the component whose audit sink is a destination of the outbox (ST-SUP-RC28-OC07).
const auditComponent = "audit-log"

// formerTable is the step that comes before the runtime migration in the emitted Migration. A database that the
// outbox component of an earlier STEGO version served holds its own stego_outbox.messages, with no tenant_id, no
// state and no row-level security. The runtime migration keeps a table that is there (CREATE TABLE IF NOT EXISTS)
// and then fails on its tenant_id index. This step drops that former table when it is empty, so the runtime
// migration creates its own; when it still holds messages, it stops the migration, so no message is lost, and the
// former worker must deliver them first. It locks the former table (ACCESS EXCLUSIVE, in the transaction of the
// migration) before it checks for messages, so a writer of the former release that still runs cannot add a message
// between the check and the drop. A table of the runtime migration has tenant_id, so the step leaves it.
const formerTable = `-- The queue table of the former outbox component, with no tenant_id, is replaced by the runtime's queue table.
DO $former$ BEGIN
	IF pg_catalog.to_regclass('stego_outbox.messages') IS NOT NULL AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute
		WHERE attrelid = pg_catalog.to_regclass('stego_outbox.messages') AND attname = 'tenant_id' AND NOT attisdropped) THEN
		-- A writer of the former release can still run: the lock waits for its transaction, and holds off its next
		-- insert, until this transaction ends, so the check below sees each message that the drop would lose.
		LOCK TABLE stego_outbox.messages IN ACCESS EXCLUSIVE MODE;
		IF EXISTS (SELECT 1 FROM stego_outbox.messages) THEN
			RAISE EXCEPTION 'outbox: stego_outbox.messages holds messages of the former outbox component'
				USING HINT = 'deliver them with the former outbox worker until the table is empty, then run this migration again';
		END IF;
		DROP TABLE stego_outbox.messages;
	END IF;
END $former$;

`

// destination is one destination of the service that a peer component owns.
type destination struct {
	// Name is the destination name on the outbox.
	Name string
	// Rules is the call of the runtime that gives its declared rules.
	Rules string
}

// runtimePlan is what the emitted wiring holds, read from the context.
type runtimePlan struct {
	Package      string
	Destinations []destination
	Audit        bool
	Kafka        bool
	// Partners is the import path of the partner destinations of the https-destination component, or empty
	// (ST-SUP-RC36-OC01).
	Partners string
}

// readRuntime gives the plan of the outbox on the runtime: one destination for each peer component that owns one.
func readRuntime(ctx gen.Context) runtimePlan {
	p := runtimePlan{Package: path.Base(ctx.OutputNamespace)}
	if ctx.PeerNamespaces[auditComponent] != "" {
		p.Audit = true
		p.Destinations = append(p.Destinations, destination{Name: "audit-sink", Rules: "auditoutbox.Rules()"})
	}
	if ctx.PeerNamespaces[kafkaComponent] != "" {
		p.Kafka = true
		p.Destinations = append(p.Destinations, destination{Name: kafkaDestination, Rules: "kafkaoutbox.Rules()"})
	}
	if namespace := ctx.PeerNamespaces[httpsdestination.Component]; namespace != "" {
		p.Partners = path.Join(ctx.ModuleName, ctx.OutDirName, namespace)
	}
	return p
}

// generateRuntime gives the files and the wiring of the outbox on the runtime.
func generateRuntime(ctx gen.Context) ([]gen.File, *gen.Wiring, error) {
	p := readRuntime(ctx)
	if p.Partners != "" {
		// The names of the partner destinations, each registered on the worker with the rules that it declares.
		names, err := httpsdestination.Destinations(ctx.PeerConfigs[httpsdestination.Component])
		if err != nil {
			return nil, nil, fmt.Errorf("outbox: %w", err)
		}
		for _, name := range names {
			p.Destinations = append(p.Destinations, destination{Name: name})
		}
	}
	source, err := format.Source(renderRuntime(p))
	if err != nil {
		return nil, nil, fmt.Errorf("outbox: formatting the outbox wiring: %w", err)
	}
	files := []gen.File{{Path: path.Join(ctx.OutputNamespace, runtimeFile), Content: source}}
	if err := gen.ValidateNamespace(ctx.OutputNamespace, files); err != nil {
		return nil, nil, err
	}
	wiring := &gen.Wiring{BackupObjects: []gen.BackupObject{
		{Schema: "stego_outbox", Name: "messages", Kind: "table"},
		{Schema: "stego_outbox", Name: "messages_sequence_seq", Kind: "sequence"},
	}}
	return files, wiring, nil
}

// renderRuntime writes the source of the outbox wiring package.
func renderRuntime(p runtimePlan) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "// Package %s is the outbox wiring of the service on the outbox runtime, github.com/910-software-solutions/stego/registry/runtime/outbox\n", p.Package)
	b.WriteString("// (ST-SUP-RC18-OC30). The queue table, its policies and its relay functions come from the runtime migration; this\n// package names the destinations of the service and wires the queue and the worker.\n")
	fmt.Fprintf(&b, "package %s\n\nimport (\n\t\"database/sql\"\n", p.Package)
	if p.Audit {
		b.WriteString("\t\"errors\"\n")
	}
	fmt.Fprintf(&b, "\n")
	if p.Audit {
		fmt.Fprintf(&b, "\t%q\n\t%q\n", runtimeAudit, runtimeAuditOutbox)
	}
	fmt.Fprintf(&b, "\t%q\n", runtimeOutbox)
	if p.Kafka {
		fmt.Fprintf(&b, "\t%q\n", runtimeKafkaOutbox)
	}
	if p.Partners != "" {
		fmt.Fprintf(&b, "\n\tpartners %q\n", p.Partners)
	}
	b.WriteString(")\n\n")

	b.WriteString("// Destinations are the names of the destinations of the service, each registered on the worker by NewWorker.\n")
	b.WriteString("var Destinations = []string{")
	for i, d := range p.Destinations {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%q", d.Name)
	}
	b.WriteString("}\n\n")

	// The declared rules of the same destinations, which the resolver of the api mode applies to a parked message
	// (ST-SUP-RP14-LC10, security review of PR #421, L3).
	b.WriteString("// Rules gives the declared rules of each destination of Destinations, must land and idempotent, which the resolver of\n// the api mode applies to a parked message (ST-SUP-RP14-LC10).\n")
	b.WriteString("func Rules() []outbox.Rules {\n\treturn ")
	if p.Partners != "" {
		b.WriteString("append(")
	}
	b.WriteString("[]outbox.Rules{")
	written := 0
	for _, d := range p.Destinations {
		if d.Rules == "" {
			continue // a partner destination: its rules come from partners.Rules
		}
		if written > 0 {
			b.WriteString(", ")
		}
		b.WriteString(d.Rules)
		written++
	}
	b.WriteString("}")
	if p.Partners != "" {
		b.WriteString(", partners.Rules()...)")
	}
	b.WriteString("\n}\n\n")

	b.WriteString("// PayloadLimits gives the payload limit of each destination of the service that sets one of its own; a\n// destination it does not name takes outbox.MaxPayloadBytes (ST-SUP-RC18-OC02).\n")
	b.WriteString("func PayloadLimits() map[string]int {\n\tlimits := map[string]int{}\n")
	if p.Audit {
		b.WriteString("\tfor name, limit := range auditoutbox.PayloadLimits() {\n\t\tlimits[name] = limit\n\t}\n")
	}
	b.WriteString("\treturn limits\n}\n\n")

	b.WriteString("// formerTable replaces the queue table of the former outbox component, which has no tenant_id: it drops that\n")
	b.WriteString("// table when it is empty and stops when it holds messages.\n")
	fmt.Fprintf(&b, "const formerTable = %q\n\n", formerTable)

	b.WriteString(`// Migration returns the statements that create the queue table, its policies and its relay functions, for
// relayRole, the outbox relay role of this service alone, which owns the relay functions, runtimeRole, the
// request-path role, and workerRole, the role that the worker mode connects as. The owner role runs them in the
// migration job, in one transaction; it needs membership in relayRole WITH SET TRUE, and no INHERIT. The text is the
// runtime migration (ST-SUP-RP01-LC19) after the step that replaces the former queue table.
func Migration(relayRole, runtimeRole, workerRole string) (string, error) {
	text, err := outbox.Migration(relayRole, runtimeRole, workerRole)
	if err != nil {
		return "", err
	}
	return formerTable + text, nil
}

// NewQueue returns the outbox queue of db with the payload limits of the destinations of the service. clock is the
// clock of the queue; nil is the database clock.
func NewQueue(db *sql.DB, clock outbox.Clock) (*outbox.Queue, error) {
	return outbox.New(db, outbox.Options{Clock: clock, PayloadLimits: PayloadLimits()})
}

`)
	if p.Audit {
		b.WriteString(`// AuditQueue returns the audit enqueuer on queue, which the audit writer and the audit jobs take: each audit
// sink message goes in the caller's transaction to the destination audit-sink (ST-SUP-RC28-OC07).
func AuditQueue(queue *outbox.Queue) (*auditoutbox.Queue, error) {
	return auditoutbox.NewQueue(queue)
}

`)
	}
	b.WriteString("// Ports holds the outside system of each destination of the service.\ntype Ports struct {\n")
	if p.Audit {
		b.WriteString("\t// AuditSink is the system that the audit-sink port binds (ST-SUP-RC28-OC07).\n\tAuditSink audit.Sink\n")
	}
	if p.Partners != "" {
		b.WriteString("\t// Partners points a partner destination at another origin, such as a fake partner of a test; the service\n\t// gives none, so each partner destination sends to its declared origin (ST-SUP-RC36-OC08).\n\tPartners partners.Targets\n")
	}
	b.WriteString("}\n\n")

	if p.Kafka {
		b.WriteString(`// NewWorker returns the delivery worker on queue with config, with each destination of the service registered
// on it, before Run. The Kafka destination reads its settings from the process environment, and takes the log
// provider of the worker for its event kafka.delivery_failed (ST-SUP-RC18-OC31).
`)
	} else {
		b.WriteString(`// NewWorker returns the delivery worker on queue with config, with each destination of the service registered
// on it, before Run.
`)
	}
	b.WriteString(`func NewWorker(queue *outbox.Queue, config outbox.WorkerConfig, ports Ports) (*outbox.Worker, error) {
	worker, err := outbox.NewWorker(queue, config)
	if err != nil {
		return nil, err
	}
`)
	if p.Audit {
		b.WriteString(`	if ports.AuditSink == nil {
		return nil, errors.New("outbox: the destination audit-sink needs the audit-sink port")
	}
	auditDestination, err := audit.NewDestination(ports.AuditSink)
	if err != nil {
		return nil, err
	}
	auditSink, err := auditoutbox.NewSink(auditDestination)
	if err != nil {
		return nil, err
	}
	if err := worker.Register(auditSink.Destination()); err != nil {
		return nil, err
	}
`)
	} else if p.Partners == "" {
		b.WriteString("\t_ = ports\n")
	}
	if p.Kafka {
		b.WriteString(`	settings, err := kafkaoutbox.ReadSettings()
	if err != nil {
		return nil, err
	}
	kafka, err := kafkaoutbox.New(settings, config.Logger)
	if err != nil {
		return nil, err
	}
	if err := worker.Register(kafka.Registration()); err != nil {
		kafka.Close()
		return nil, err
	}
`)
	}
	if p.Partners != "" {
		b.WriteString(`	// The partner destinations of the https-destination component, each with the rules that it declares and its
	// status lookup; the worker does not start while a credential file is missing or not private (ST-SUP-RC36-OC01,
	// ST-SUP-RC36-OC06).
	if err := partners.Register(worker, ports.Partners); err != nil {
		return nil, err
	}
`)
	}
	b.WriteString("\treturn worker, nil\n}\n")
	return b.Bytes()
}
