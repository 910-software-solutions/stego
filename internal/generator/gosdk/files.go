package gosdk

import (
	_ "embed"
	"fmt"
	"go/ast"
	"slices"
	"strings"
	"unicode"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/910-software-solutions/stego/internal/openapicontract"
)

//go:embed files.go.tmpl
var filesSource string

// fileOperation is what one operation of the document does with files: the one that its body is, the one that its
// answer is, or parts with its JSON body (ST-SUP-RC06-OC13).
type fileOperation struct {
	upload, download *openapicontract.File
	// parts tells that the operation is a command with files, and formOnly that it takes its JSON in no other form.
	parts, formOnly bool
}

// fileOperations gives the operations of doc with files, by the key of their operation ID, and takes the form with
// parts off each command, because the client writes that form itself.
func fileOperations(doc *openapi3.T) (map[string]fileOperation, error) {
	out, keys := map[string]fileOperation{}, map[string]string{}
	for _, item := range doc.Paths.Map() {
		for method, op := range item.Operations() {
			key := operationKey(op.OperationID)
			var file fileOperation
			var err error
			if op.RequestBody != nil {
				if file.upload, err = openapicontract.FileOf(op.RequestBody.Value.Content); err != nil {
					return nil, err
				}
				if content := op.RequestBody.Value.Content; content["multipart/form-data"] != nil {
					file.parts = true
					content["application/json"], file.formOnly = openapicontract.CommandBody(content)
					delete(content, "multipart/form-data")
				}
			}
			if ok := op.Responses.Value("200"); method == "GET" && ok != nil {
				if file.download, err = openapicontract.FileOf(ok.Value.Content); err != nil {
					return nil, err
				}
			}
			if file == (fileOperation{}) {
				continue
			}
			if other, taken := keys[key]; taken {
				return nil, fmt.Errorf("the SDK operations %s and %s have names that Go does not tell apart", other, op.OperationID)
			}
			keys[key], out[key] = op.OperationID, file
		}
	}
	return out, nil
}

// operationKey gives an operation ID, or the Go name that the backend makes of it, with its letters and digits alone.
func operationKey(name string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, name)
}

// uploadMethod gives the method of an upload: the parameters of the operation and a FileUpload in place of the raw body.
func uploadMethod(name, params, args, result string, file *openapicontract.File) string {
	return fmt.Sprintf(`// %[1]sWithResponse sends the bytes of one file, at most %[5]d of them, and holds no more than a piece of it in memory.
func(c *Client)%[1]sWithResponse(%[2]s,file FileUpload)(%[4]s,error){
 if err:=file.check(%[5]d,%#[6]v);err!=nil{return nil,err}
 return transfer(c,ctx,file.Body,file.Bytes,0,nil,func(server string)(*http.Request,error){return wire.New%[1]sRequestWithBody(server%[3]s,file.MediaType,nil)},wire.Parse%[1]sResponse)
}
`, name, params, args, result, file.Bytes, file.Types)
}

// downloadMethod gives the method of a download, which writes the bytes of the file to a writer of the caller.
func downloadMethod(name, params, args, result string, file *openapicontract.File) string {
	return fmt.Sprintf(`// %[1]sWithResponse writes the bytes of the file, at most %[5]d of them, to to when the answer is 200. The Body of the
// response is then empty, and DownloadName gives the name of the file. After an error to can hold a part of the file.
func(c *Client)%[1]sWithResponse(%[2]s,to io.Writer)(%[4]s,error){
 if to==nil{return nil,errors.New("SDK download needs a writer")}
 return transfer(c,ctx,nil,0,%[5]d,to,func(server string)(*http.Request,error){return wire.New%[1]sRequest(server%[3]s)},wire.Parse%[1]sResponse)
}
`, name, params, args, result, file.Bytes)
}

// partsMethod gives the method of a command that sends files with its JSON body.
func partsMethod(name, params, args, body, result string) string {
	return fmt.Sprintf(`// %[1]sWithFiles sends the command with the files that its body names, each by the text of the member that holds it.
func(c *Client)%[1]sWithFiles(%[2]s,files ...CommandFile)(%[4]s,error){
 body,kind,err:=form(%[5]s,files)
 if err!=nil{return nil,err}
 return transfer(c,ctx,bytes.NewReader(body),int64(len(body)),0,nil,func(server string)(*http.Request,error){return wire.New%[1]sRequestWithBody(server%[3]s,kind,nil)},wire.Parse%[1]sResponse)
}
`, name, params, args, result, body)
}

// withoutRawBody gives the parameters of a method of the backend that takes a raw body, without the two for the media
// type and the body.
func withoutRawBody(params []*ast.Field) []*ast.Field {
	return slices.DeleteFunc(slices.Clone(params), func(f *ast.Field) bool {
		return len(f.Names) == 1 && (f.Names[0].Name == "contentType" || f.Names[0].Name == "body")
	})
}
