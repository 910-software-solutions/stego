package delivery

// Konflux is the CI provider Konflux of ST-VO51 (ST-INT02): it runs the Konflux standard pipeline from the
// service's generated PipelineRun, with the STEGO checks, and signs images with Tekton Chains.
const Konflux = "konflux"

// The folder of the Konflux CI file in the project folder (ST-DLV-EN03-TB): Pipelines as Code reads each
// PipelineRun in it.
const konfluxFolder = ".tekton/"

// konfluxPrefetch is the prefetch-input of the Konflux build: the Go modules of the go.mod and go.sum at the root of
// the project folder, which the prefetch puts where the Containerfile reads them (PrefetchedModules).
const konfluxPrefetch = `{"type": "gomod", "path": "."}`

// konfluxPipelineRun renders the Pipelines-as-Code PipelineRun of the service on Konflux (ST-INT02-AD): one
// PipelineRun on a push to main that references the Konflux standard pipeline bundle by its sha256 digest and passes
// the STEGO checks bundle, by its sha256 digest, and the trusted signer, with the hermetic build and the gomod
// prefetch on. WritePipeline refuses the pins before this call when a reference is not a sha256 digest.
func konfluxPipelineRun(service string, pins PipelinePins) map[string]any {
	return map[string]any{
		"apiVersion": "tekton.dev/v1",
		"kind":       "PipelineRun",
		"metadata": map[string]any{"name": service + "-on-push", "labels": map[string]any{"app.kubernetes.io/name": service},
			"annotations": map[string]any{"pipelinesascode.tekton.dev/on-event": "[push]", "pipelinesascode.tekton.dev/on-target-branch": "[main]"}},
		"spec": map[string]any{
			"pipelineRef": map[string]any{"resolver": "bundles", "params": []any{
				map[string]any{"name": "bundle", "value": pins.Pipeline},
				map[string]any{"name": "name", "value": "docker-build"},
				map[string]any{"name": "kind", "value": "pipeline"},
			}},
			"params": []any{
				map[string]any{"name": "service", "value": service},
				map[string]any{"name": "stego-checks", "value": pins.Checks},
				map[string]any{"name": "trusted-signer", "value": pins.Signer},
				// The build of the standard pipeline reads the offline Containerfile, prefetches the Go modules
				// of go.sum, and builds with the network off (ST-DLV-UC03-R04).
				map[string]any{"name": "dockerfile", "value": ContainerFile},
				map[string]any{"name": "hermetic", "value": "true"},
				map[string]any{"name": "prefetch-input", "value": konfluxPrefetch},
			},
		},
	}
}
