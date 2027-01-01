package compiler

import (
	"bytes"
	"fmt"
)

// writeDatabaseConfiguration reads the connection string of the main.go pool. A refused setting gives the stage
// service.start.setting.<component>.<variable>, as the runtime names it (ST-SUP-RP14-LC05), where component is the
// component that supplies the database opener, read from the wiring; with no such component the stage has no
// component.
func writeDatabaseConfiguration(buf *bytes.Buffer, component string) {
	prefix := "service.start.setting."
	if componentName.MatchString(component) {
		prefix += component + "."
	}
	buf.WriteString("\tstegoStage = \"database.configure\"\n")
	fmt.Fprintf(buf, "\tdsn, err := stegoDatabaseURL()\n\tif err != nil {\n\t\tstegoStage = stegoDatabaseStage(%q)\n\t\treturn &stegoDatabaseFault{cause: err, settings: true}\n\t}\n", prefix)
}

// The process reads database secrets before it creates a pool or a listener.
// A refused setting names its variable in the stage, as the runtime names it
// (ST-SUP-RP14-LC05), and never its value.
const databaseConfigSource = `

// stegoDatabaseStage names the setting that stegoDatabaseURL refused, after
// prefix: both settings when both are set, the file form when only it is
// set, else DATABASE_URL. It reads no value.
func stegoDatabaseStage(prefix string) string {
 url, file := os.Getenv("DATABASE_URL") != "", os.Getenv("DATABASE_URL_FILE") != ""
 switch {
 case url && file:
  return prefix + "DATABASE_URL+DATABASE_URL_FILE"
 case file:
  return prefix + "DATABASE_URL_FILE"
 }
 return prefix + "DATABASE_URL"
}

// stegoDatabaseFault is a database pool of the process that did not open or did not answer the ping at start. Its
// text is fixed; it unwraps to the error of the driver, so the failure record reads its SQLSTATE, such as 28P01, or
// its network class, and never its text. The record names the fault class, the object database and a
// fixed remedy, as the runtime of an api names them for a pool that did not open (walkthrough 25, P3-11).
type stegoDatabaseFault struct{ cause error; settings bool }

func (f *stegoDatabaseFault) Error() string { return "the database of the service did not accept the connection" }
func (f *stegoDatabaseFault) Unwrap() error { return f.cause }
// FaultClass gives the class as the service runtime classes a pool that did not open: a refused setting, a
// certificate that does not verify, a refused login, a database that is not there, a host name that does not
// resolve, or the connection.
func (f *stegoDatabaseFault) FaultClass() string {
 var dns *net.DNSError
 switch code := stegoSQLState(f.cause); {
 case f.settings: return "database.settings"
 case stegoCauseClass(f.cause) == "certificate_refused": return "database.certificate"
 case strings.HasPrefix(code, "28"): return "database.authentication"
 case code == "3D000": return "database.not_found"
 case code == "" && errors.As(f.cause, &dns): return "database.host"
 }
 return "database.connection"
}
func (f *stegoDatabaseFault) FaultObject() string { return "database" }
func (f *stegoDatabaseFault) FaultRemedy() string {
 switch f.FaultClass() {
 case "database.settings": return "the setting DATABASE_URL or DATABASE_URL_FILE is refused: set one of the two, and give the file an absolute path that only the service may read, then start the service again"
 case "database.authentication": return "the database refused the login of DATABASE_URL: correct its user and its password, and check that the role may log in; then start the service again"
 case "database.not_found": return "the server has no database of the name in DATABASE_URL: make the database or correct the name, then start the service again"
 case "database.certificate": return "the certificate of the database does not verify: check that it is valid, names the host of DATABASE_URL and is signed by an authority that the service trusts, then start the service again"
 case "database.host": return "the host name in DATABASE_URL does not resolve; the service waits, not ready, and tries again. When it does not pass, correct the host name or its DNS record"
 }
 return "the database did not accept the connection or closed it, as while it starts; the service waits, not ready, and tries again. When it does not pass, check DATABASE_URL and that the database runs"
}
func (f *stegoDatabaseFault) CauseClass() string {
 if f.settings { return "invalid_setting" }
 return "connection_failed"
}

func stegoDatabaseURL() (string,error) {
 value:=os.Getenv("DATABASE_URL")
 name:=os.Getenv("DATABASE_URL_FILE")
 invalid:=errors.New("invalid database configuration source")
 if (value=="")== (name==""){return "",invalid}
 if name==""{
  if len(value)>65536{return "",invalid}
  return value,nil
 }
 if len(name)>4096 || !filepath.IsAbs(name){return "",invalid}
 // Follow projected-volume symlinks. Check the opened descriptor so a path
 // replacement cannot bypass the file type and permission checks.
 file,err:=os.OpenFile(name,os.O_RDONLY|syscall.O_NONBLOCK,0)
 if err!=nil{return "",invalid}
 defer file.Close()
 info,err:=file.Stat()
 if err!=nil || !info.Mode().IsRegular() || info.Size()>65536 || info.Mode().Perm()&0137!=0{return "",invalid}
 data,err:=io.ReadAll(io.LimitReader(file,65537))
 if err!=nil || len(data)>65536{return "",invalid}
 value=string(data)
 if strings.HasSuffix(value,"\r\n"){value=value[:len(value)-2]}else{value=strings.TrimSuffix(value,"\n")}
 if value=="" || strings.ContainsAny(value,"\x00\r\n"){return "",invalid}
 return value,nil
}
`
