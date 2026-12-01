//go:build stegotesthook

package registry

// AddGABeforeTheBar adds a component at its exact digest to the compiled-in list of the ga components of before the
// quality bar (gaBeforeTheBar), as a reviewed change of ladder.go would. Only a test build of stego (go build -tags
// stegotesthook) holds this function, so a product build has no way to change the list (sec-80f G3).
func AddGABeforeTheBar(name, digest string) {
	gaBeforeTheBar[name] = digest
}
