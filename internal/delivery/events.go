package delivery

// The event types of Delivering (ST-DLV-EV01, EV02, EV04 and EV05). An event that Delivering publishes has a versioned
// record at a known address as its durable form (ST-STD-TRUST-R06): the delivery pipeline written is the CI file in
// the service's own sources, which a command that hears it reads at its next run (PipelineWrittenIn). No relay or
// running service carries it.

// RequirementsWritten tells that a service's platform requirements changed; the platform reads them to prepare its
// environments (ST-DLV-EV01).
type RequirementsWritten struct {
	Service string `json:"service"`
	// RequirementsDigest is the digest of the new file.
	RequirementsDigest string `json:"requirements_digest"`
}

// PipelineWritten tells that a service's CI file changed (ST-DLV-EV02): the CI system and the pinned pipeline it
// calls.
type PipelineWritten struct {
	Provider string `json:"provider"`
	Pipeline string `json:"pipeline"`
}

// ApplicationWritten tells that a service's delivery object changed (ST-DLV-EV04).
type ApplicationWritten struct {
	Service string `json:"service"`
}

// CandidatePassed tells that an image passed every STEGO check and may be released for delivery (ST-DLV-EV05). Its
// durable form is the CI provider's attestation store or an OCI referrer; stego delivery check (ST-DLV-CMD05), which
// writes it, is not built yet.
type CandidatePassed struct {
	ImageDigest       string `json:"image_digest"`
	BuildRecordDigest string `json:"build_record_digest"`
	// Provider is the CI system that built the image.
	Provider string `json:"provider"`
}

// PipelineWrittenIn gives the delivery pipeline written event of the CI file data of the provider, as the service's
// sources hold it (ST-STD-TRUST-R06): it reads the file back through LoadPipeline, which refuses a file that is not in
// the shape STEGO writes or whose references are not pinned, and names the provider and the pinned pipeline.
func PipelineWrittenIn(provider string, data []byte) (PipelineWritten, error) {
	pipeline, err := LoadPipeline(provider, data)
	if err != nil {
		return PipelineWritten{}, err
	}
	return PipelineWritten{Provider: pipeline.Provider, Pipeline: pipeline.Pins.Pipeline}, nil
}
