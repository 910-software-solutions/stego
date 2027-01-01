package scim

import "encoding/json"

// Configuration gives the ServiceProviderConfig of a service whose SCIM address is base: what of the standard it serves.
func Configuration(base string) json.Marshaler {
	supported := func(yes bool) map[string]bool { return map[string]bool{"supported": yes} }
	return attributes{"schemas": []string{configSchema}, "patch": supported(true), "changePassword": supported(false), "sort": supported(false), "etag": supported(true),
		"bulk":   map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter": map[string]any{"supported": true, "maxResults": MaxCount},
		"authenticationSchemes": []map[string]any{
			{"type": "oauthbearertoken", "name": "Bearer token", "description": "The secret of the directory connection", "primary": true},
			{"type": "oauth2", "name": "OAuth 2.0 client credentials", "description": "A token for one hour, from " + base + "/token"}},
		"meta": map[string]string{"resourceType": "ServiceProviderConfig", "location": base + "/ServiceProviderConfig"}}
}

// ResourceTypes gives the two resource types, by their name.
func ResourceTypes(base string) map[string]json.Marshaler {
	kind := func(name, endpoint, schema, description string) json.Marshaler {
		return attributes{"schemas": []string{typeSchema}, "id": name, "name": name, "endpoint": endpoint, "description": description, "schema": schema,
			"meta": map[string]string{"resourceType": "ResourceType", "location": base + "/ResourceTypes/" + name}}
	}
	return map[string]json.Marshaler{"User": kind("User", "/Users", UserSchema, "A person of the directory"), "Group": kind("Group", "/Groups", GroupSchema, "A group of the directory")}
}

// Schemas gives the two schemas, by their URN, with the attributes that the service keeps and no other.
func Schemas(base string) map[string]json.Marshaler {
	attribute := func(name, kind, description string, change func(map[string]any)) map[string]any {
		a := map[string]any{"name": name, "type": kind, "multiValued": false, "description": description, "required": false, "mutability": "readWrite", "returned": "default"}
		if kind == "string" {
			a["caseExact"], a["uniqueness"] = false, "none"
		}
		if change != nil {
			change(a)
		}
		return a
	}
	text := func(name, description string) map[string]any { return attribute(name, "string", description, nil) }
	many := func(parts ...map[string]any) func(map[string]any) {
		return func(a map[string]any) { a["multiValued"], a["subAttributes"] = true, parts }
	}
	schema := func(id, name, description string, attributesOf ...map[string]any) json.Marshaler {
		return attributes{"schemas": []string{schemaSchema}, "id": id, "name": name, "description": description, "attributes": attributesOf,
			"meta": map[string]string{"resourceType": "Schema", "location": base + "/Schemas/" + id}}
	}
	return map[string]json.Marshaler{
		UserSchema: schema(UserSchema, "User", "A person of the directory",
			attribute("userName", "string", "The name with which the person signs in, once in the connection", func(a map[string]any) { a["required"], a["uniqueness"] = true, "server" }),
			text("displayName", "The name of the person for others"),
			attribute("name", "complex", "The parts of the name", func(a map[string]any) {
				a["subAttributes"] = []map[string]any{text("formatted", "The full name"), text("familyName", "The family name"), text("givenName", "The given name")}
			}),
			attribute("emails", "complex", "The addresses of the person, which find no account", many(text("value", "The address"), text("type", "The kind, such as work"), attribute("primary", "boolean", "The first address", nil))),
			attribute("active", "boolean", "False takes the person out of the tenant at once", nil)),
		GroupSchema: schema(GroupSchema, "Group", "A group of the directory",
			attribute("displayName", "string", "The name of the group", func(a map[string]any) { a["required"] = true }),
			attribute("members", "complex", "The people of the group", many(attribute("value", "string", "The ID of the person here", func(a map[string]any) { a["mutability"], a["caseExact"] = "immutable", true })))),
	}
}
