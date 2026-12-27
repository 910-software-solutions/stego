package gen

import "slices"

// EnvironmentGuardSource is the Go source of stegoRefuseEnvironment, which each emitted main calls first (the
// service, a controller process and an RPC process). Libraries that the components use read environment variables
// of their own: the pgx driver reads its PG variables for each part that a connection string leaves out, grpc-go reads
// GRPC_ variables, and the Go standard library reads SSL_CERT_FILE and SSL_CERT_DIR, which can change TLS trust, and
// GODEBUG. The guard stops the process when one of those has a value, so that only the declared variables configure
// the service (#344 security review M2). The log settings of grpc-go stay allowed, and so does a GODEBUG with no
// tls, x509 or http2debug setting, such as panicnil=1: a tls or x509 setting can turn a TLS or certificate check off,
// and http2debug logs the HTTP/2 header fields, with the bearer tokens in them (#370 security review L3). The guard names the
// variable, never its value, in one failure record of the form of each other one, and ends with the exit code 2. It uses
// only the packages os and time, which each main imports.
const EnvironmentGuardSource = `
// stegoRefuseEnvironment stops the process when the environment gives a value to a variable that a library would
// read and that the service does not take. It names the variable, never its value, in the failure record of the
// process, before anything else is read, so the record names no service.
func stegoRefuseEnvironment() {
	for _, entry := range os.Environ() {
		name, value := entry, ""
		for i := 0; i < len(entry); i++ {
			if entry[i] == '=' {
				name, value = entry[:i], entry[i+1:]
				break
			}
		}
		if value == "" || !stegoRefusedVariable(name) && !(name == "GODEBUG" && stegoWeakensTLS(value)) {
			continue
		}
		object := make([]byte, 0, len(name))
		for i := 0; i < len(name); i++ {
			c := name[i]
			if !(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
				name, object = "with a name that is not plain", []byte("environment_variable")
				break
			}
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			object = append(object, c)
		}
		os.Stderr.WriteString("{\"timestamp\":\"" + time.Now().UTC().Format(time.RFC3339Nano) + "\",\"severity\":\"ERROR\",\"service.name\":\"unknown_service\"," +
			"\"event.name\":\"service.failed\",\"message\":\"Service failed\",\"attributes\":{\"stego.stage\":\"environment\",\"stego.fault\":\"setting\",\"stego.object\":\"" + string(object) +
			"\",\"stego.remedy\":\"the environment variable " + name + " is not taken by this service, as a library would read it: remove it and give its setting through a declared variable, then start the process again\",\"stego.cause\":\"invalid_setting\"}}\n")
		os.Exit(2)
	}
}

// stegoRefusedVariable tells whether a library reads the variable and the service does not take it.
func stegoRefusedVariable(name string) bool {
	switch name {
	case "SSL_CERT_FILE", "SSL_CERT_DIR",
		// The names that the pgx driver reads (pgconn), and no other name that starts with PG, such as PG_IMAGE.
		"PGAPPNAME", "PGCHANNELBINDING", "PGCONNECT_TIMEOUT", "PGDATABASE", "PGHOST", "PGMAXPROTOCOLVERSION", "PGMINPROTOCOLVERSION", "PGOPTIONS", "PGPASSFILE", "PGPASSWORD", "PGPORT", "PGREQUIREAUTH", "PGSERVICE", "PGSERVICEFILE", "PGSSLCERT", "PGSSLKEY", "PGSSLMODE", "PGSSLNEGOTIATION", "PGSSLPASSWORD", "PGSSLROOTCERT", "PGSSLSNI", "PGTARGETSESSIONATTRS", "PGTZ", "PGUSER":
		return true
	case "GRPC_GO_LOG_SEVERITY_LEVEL", "GRPC_GO_LOG_VERBOSITY_LEVEL", "GRPC_GO_LOG_FORMATTER":
		return false
	}
	return len(name) >= 5 && name[:5] == "GRPC_"
}

// stegoWeakensTLS tells whether a GODEBUG value holds a tls or an x509 setting, which can turn a TLS check off, or
// an http2debug setting, which logs the header fields of each HTTP/2 request.
func stegoWeakensTLS(value string) bool {
	start := 0
	for i := 0; i <= len(value); i++ {
		if i == len(value) || value[i] == ',' {
			key := value[start:i]
			for len(key) > 0 && key[0] == ' ' {
				key = key[1:]
			}
			if len(key) >= 3 && key[:3] == "tls" || len(key) >= 4 && key[:4] == "x509" || len(key) >= 10 && key[:10] == "http2debug" {
				return true
			}
			start = i + 1
		}
	}
	return false
}
`

// RefusedVariable is stegoRefusedVariable for a test of the release scan: whether the guard refuses a variable by its
// name. GODEBUG is refused only with a tls, x509 or http2debug setting.
func RefusedVariable(name string) bool {
	switch name {
	case "SSL_CERT_FILE", "SSL_CERT_DIR":
		return true
	case "GRPC_GO_LOG_SEVERITY_LEVEL", "GRPC_GO_LOG_VERBOSITY_LEVEL", "GRPC_GO_LOG_FORMATTER":
		return false
	}
	return slices.Contains(PGVariables, name) || len(name) >= 5 && name[:5] == "GRPC_"
}

// PGVariables are the names that the pgx driver reads, which the guard refuses: the PG names of the pgconn source of
// the pgx version that the runtime module requires, the same list that the release scan takes from that source. A
// name that starts with PG and that pgx does not read, such as PG_IMAGE, is not refused.
var PGVariables = []string{"PGAPPNAME", "PGCHANNELBINDING", "PGCONNECT_TIMEOUT", "PGDATABASE", "PGHOST", "PGMAXPROTOCOLVERSION", "PGMINPROTOCOLVERSION", "PGOPTIONS", "PGPASSFILE", "PGPASSWORD", "PGPORT", "PGREQUIREAUTH", "PGSERVICE", "PGSERVICEFILE", "PGSSLCERT", "PGSSLKEY", "PGSSLMODE", "PGSSLNEGOTIATION", "PGSSLPASSWORD", "PGSSLROOTCERT", "PGSSLSNI", "PGTARGETSESSIONATTRS", "PGTZ", "PGUSER"}
