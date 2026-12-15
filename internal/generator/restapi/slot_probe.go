package restapi

import (
	"bytes"
	"fmt"
	"path"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/domainprobe"
	"github.com/910-software-solutions/stego/internal/types"
)

// probeComponent is the domain-probe component, which generates the probe of each slot binding (ST-SUP-RC34).
const probeComponent = "domain-probe"

// probesImport is the import path of the domain probes of the service, or empty when it has none.
func (w *runtimeHandlerWriter) probesImport() string {
	ns := w.ctx.PeerNamespaces[probeComponent]
	if ns == "" {
		return ""
	}
	return path.Join(w.ctx.ModuleName, w.ctx.OutDirName, ns)
}

// slotBinding is the name of the slot binding of sp in the collection, as the domain probes name its emitter:
// <collection>.<slot>.
func (w *runtimeHandlerWriter) slotBinding(sp collectionSlotParam) string {
	return w.c.decl.Name + "." + sp.SlotName
}

// slotProbe tells whether the domain probes hold the probe of the slot binding of sp: the service has the
// domain-probe component, and the binding is one of its emitters.
func (w *runtimeHandlerWriter) slotProbe(sp collectionSlotParam) bool {
	if w.probesImport() == "" {
		return false
	}
	binding := w.slotBinding(sp)
	for _, e := range w.ctx.Emitters {
		if e.Kind == gen.EmitterSlotBinding && e.Name == binding {
			return true
		}
	}
	return false
}

// beforeProbes tells whether a before slot of op gets the probe of its binding.
func (w *runtimeHandlerWriter) beforeProbes(op types.Operation) bool {
	before, _ := slotsForOp(op, w.c.slots)
	for _, sp := range before {
		if w.slotProbe(sp) {
			return true
		}
	}
	return false
}

// slotProbes tells whether the handler file binds the probe of a slot binding, so it imports the domain probes.
func (w *runtimeHandlerWriter) slotProbes() bool {
	for _, op := range w.c.decl.Operations {
		if w.beforeProbes(op) {
			return true
		}
	}
	return false
}

// slotCallsStart writes, before the Run of the command of op, the probe calls of its before slot fills.
func (w *runtimeHandlerWriter) slotCallsStart(op types.Operation) {
	if w.beforeProbes(op) {
		w.f("\tvar slotCalls slotProbeCalls\n")
	}
}

// slotCallsEnd writes, once Run returned, the end of the probe calls of the before slot fills of op with the outcome
// of the command: committed when it wrote, rolled back on an error or a halt.
func (w *runtimeHandlerWriter) slotCallsEnd(op types.Operation) {
	if w.beforeProbes(op) {
		w.f("\tslotCalls.end(err == nil && !halted(result))\n")
	}
}

// slotCheck gives the writer of the call of a before slot fill and the handling of its result. When the domain
// probes hold the probe of its binding, the handler binds it in the context that it passes the fill, bound to the
// call's span context, the verified tenant and principal and the binding name, and the slot's protobuf request
// stays as it is (ST-SUP-RC20-OC36, ST-SUP-INV14).
func (w *runtimeHandlerWriter) slotCheck(sp collectionSlotParam) func(*bytes.Buffer, string) {
	if !w.slotProbe(sp) {
		return emitRuntimeSlotCheck
	}
	binding := w.slotBinding(sp)
	return func(buf *bytes.Buffer, fieldName string) {
		fmt.Fprintf(buf, "\t\tslotCtx, slotCall := slotCalls.bind(ctx, h.rt.Probes, b, %q, probes.%s)\n", binding, domainprobe.BindFunc(binding))
		fmt.Fprintf(buf, "\t\tslotResult, slotErr := h.%s.Evaluate(slotCtx, slotReq)\n", fieldName)
		fmt.Fprintf(buf, "\t\treturned(slotCall)\n")
		emitSlotResult(buf)
	}
}
