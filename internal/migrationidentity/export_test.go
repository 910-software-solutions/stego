package migrationidentity

// The build of the migration identity, for the external test of ST-DLV-DS03-T04 in build_target_test.go.
const BuildGoVersion = buildGoVersion

// BuildTags gives the tool tags and the release tags of the build.
func BuildTags() (toolTags, releaseTags []string) {
	return buildTarget.ToolTags, buildTarget.ReleaseTags
}
